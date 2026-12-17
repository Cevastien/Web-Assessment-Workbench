import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock,Mock,patch
import httpx
from app import main
from app.finding_confidence import confidence_profiles,estimate_confidence

def row(id,url="https://example.test/page?token=private-query"):
    return SimpleNamespace(id=id,title="Missing header",url=url,description="Response header absent",scanner_observation={"confidence":"2","method":"GET"},evidence="raw-private-evidence",verification="needs_review")
def response(items):
    return httpx.Response(200,json={"choices":[{"finish_reason":"stop","message":{"content":json.dumps({"assessments":items})}}]})
class FindingConfidenceTests(unittest.IsolatedAsyncioTestCase):
    async def test_bounded_profiles_preserve_ids_and_disclose_shared_evidence(self):
        rows=[row("a"),row("b")]
        client=AsyncMock();client.__aenter__.return_value=client
        client.post.return_value=response({"c1":{"percent":73,"reason":"The recorded observation supports a header issue; inspect the actual response to verify it."}})
        with patch.dict(os.environ,{"GROQ_API_KEY":"test-key","AI_PROVIDER":"groq"}),patch("app.finding_confidence.httpx.AsyncClient",return_value=client):
            result=await estimate_confidence(rows,main.sanitize_json)
        client.post.assert_awaited_once()
        sent=client.post.call_args.kwargs["json"]["messages"][1]["content"]
        self.assertNotIn("private-query",sent);self.assertNotIn("raw-private-evidence",sent)
        self.assertEqual(result["status"],"complete");self.assertEqual(set(result["estimates"]),{"a","b"})
        self.assertEqual(result["estimates"]["a"]["percent"],73);self.assertEqual(result["estimates"]["a"]["shared_observations"],2)
        self.assertEqual(result["coverage"]["assessed_findings"],2)
        self.assertTrue(all(r.verification=="needs_review" for r in rows))
    async def test_invalid_percent_or_ids_never_become_displayed_scores(self):
        for items in [{"c1":{"percent":101,"reason":"Bad range"}},{"c1":{"percent":True,"reason":"Boolean"}},{"c1":{"percent":2.5,"reason":"Fraction"}},{"unknown":{"percent":80,"reason":"Wrong finding"}}]:
            client=AsyncMock();client.__aenter__.return_value=client;client.post.return_value=response(items)
            with patch.dict(os.environ,{"GROQ_API_KEY":"test-key","AI_PROVIDER":"groq"}),patch("app.finding_confidence.httpx.AsyncClient",return_value=client):
                result=await estimate_confidence([row("a")],main.sanitize_json)
            self.assertEqual(result["status"],"failed");self.assertEqual(result["estimates"],{})
    async def test_partial_provider_failure_preserves_only_completed_estimates(self):
        client=AsyncMock();client.__aenter__.return_value=client
        client.post.side_effect=[response({"c1":{"percent":0,"reason":"Evidence does not establish this issue."}}),httpx.Response(429),httpx.Response(429)]
        with patch.dict(os.environ,{"GROQ_API_KEY":"test-key","AI_PROVIDER":"groq"}),patch("app.finding_confidence.httpx.AsyncClient",return_value=client),patch("app.finding_confidence.BATCH_SIZE",1),patch("app.finding_confidence.asyncio.sleep",new_callable=AsyncMock):
            result=await estimate_confidence([row("a"),row("b","https://example.test/app.js")],main.sanitize_json)
        self.assertEqual(result["status"],"partial");self.assertEqual(set(result["estimates"]),{"a"});self.assertEqual(result["estimates"]["a"]["percent"],0)
    async def test_missing_key_has_no_fake_scores_or_network_calls(self):
        with patch.dict(os.environ,{"GROQ_API_KEY":""}),patch("app.finding_confidence.httpx.AsyncClient") as client:
            result=await estimate_confidence([row("a")],main.sanitize_json)
        self.assertEqual(result["status"],"unavailable");self.assertFalse(result["estimates"]);client.assert_not_called()
    async def test_resource_scope_is_not_collapsed_into_one_profile(self):
        profiles=confidence_profiles([row("a"),row("b","https://example.test/app.js")],main.sanitize_json)
        self.assertEqual(len(profiles),2)

    async def test_confidence_upgrade_reuses_saved_report_and_preserves_assessor_decisions(self):
        cached={"status":"complete","schema_version":4,"summary":"Existing saved guidance"}
        scan=SimpleNamespace(id="scan",raw_output={"ai_report":cached})
        db=Mock();db.scalars.return_value.all.return_value=[row("a")]
        progress=Mock()
        result={"status":"complete","estimates":{"a":{"percent":71,"reason":"Limited evidence"}}}
        with patch("app.scan_ai.analyze_scan",new_callable=AsyncMock) as report_call,patch("app.finding_confidence.estimate_confidence",new_callable=AsyncMock,return_value=result) as confidence_call:
            await main.finish_scan_ai(scan,db,progress)
        report_call.assert_not_called();confidence_call.assert_awaited_once()
        output=progress.call_args.args[2]
        self.assertEqual(output["ai_report"],cached);self.assertEqual(output["ai_confidence"],result)
        self.assertEqual(db.scalars.return_value.all.return_value[0].verification,"needs_review")

    async def test_code_upgrade_preserves_prior_report_on_provider_failure(self):
        cached={"status":"complete","schema_version":3,"summary":"Saved working guidance"}
        confidence={"status":"complete","estimates":{"a":{"percent":71,"reason":"Saved estimate"}}}
        scan=SimpleNamespace(id="scan",raw_output={"ai_report":cached,"ai_confidence":confidence})
        db=Mock();db.scalars.return_value.all.return_value=[row("a")];progress=Mock()
        with patch("app.scan_ai.analyze_scan",new_callable=AsyncMock,return_value={"status":"failed","schema_version":4,"detail":"Provider unavailable"}),patch("app.main.asyncio.sleep",new_callable=AsyncMock),patch("app.finding_confidence.estimate_confidence",new_callable=AsyncMock) as confidence_call:
            await main.finish_scan_ai(scan,db,progress)
        confidence_call.assert_not_called()
        output=progress.call_args.args[2]
        self.assertEqual(output["ai_report"]["summary"],cached["summary"])
        self.assertTrue(output["ai_report"]["code_upgrade_failed"])
        self.assertEqual(output["ai_confidence"],confidence)

    async def test_rate_limit_retries_once_without_fabricating_confidence(self):
        client=AsyncMock();client.__aenter__.return_value=client
        client.post.side_effect=[httpx.Response(429,headers={"retry-after":"999"}),response({"c1":{"percent":61,"reason":"Limited supplied evidence supports the observation."}})]
        with patch.dict(os.environ,{"GROQ_API_KEY":"test-key","AI_PROVIDER":"groq"}),patch("app.finding_confidence.httpx.AsyncClient",return_value=client),patch("app.finding_confidence.asyncio.sleep",new_callable=AsyncMock) as sleep:
            result=await estimate_confidence([row("a")],main.sanitize_json)
        self.assertEqual(result["status"],"complete")
        self.assertEqual(client.post.await_count,2)
        sleep.assert_awaited_once_with(60)
        self.assertEqual(result["estimates"]["a"]["percent"],61)
