import json
import os
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import httpx
from app import main, scan_ai

def observation(index, title="Missing header"):
    return SimpleNamespace(title=title, scanner_severity="medium", risk_level="medium", assessor_severity=None, severity_override=None,
        url=f"https://example.test/page{index}?token=private-query", description="password=private-value Header absent",
        remediation="Set the header", verification="needs_review")

class ScanAiTests(unittest.IsolatedAsyncioTestCase):
    async def test_many_observations_use_one_report_request_with_redacted_grouped_context(self):
        rows = [observation(index) for index in range(80)]
        client = AsyncMock()
        client.__aenter__.return_value = client
        payload = {"summary": "Review the missing header.", "priorities": [{"group_id": "g1", "title": "Model title",
            "reason": "Repeated configuration observation", "recommended_action": "Verify and set the response header."}],
            "next_steps": ["Review evidence"], "limitations": ["Not an exploit confirmation"], "guidance": [{
                "group_id":"g1", "plain_english":"A browser protection is missing.", "technical_details":"The response header is absent.",
                "how_to_check":[{"action":"Inspect response headers", "expected_result":"Header is missing"}],
                "how_to_fix":["Configure the response header"], "verify_fix":[{"action":"Request the page again", "expected_result":"Header is present"}],
                "false_positive_notes":"A different response can have different headers.", "evidence_to_record":["URL and redacted response headers"], "code_examples":[{"kind":"check","label":"Inspect headers","language":"powershell","code":"curl.exe -I 'https://example.test/page0'","where_to_use":"Read-only command on your local computer.","expected_result":"Inspect the response headers.","file_path":"invented.conf"}]}]}
        # Match the strict provider wire format: keyed groups with single check objects.
        advice=payload["guidance"][0]
        advice.pop("group_id")
        for field in ("how_to_check","verify_fix","how_to_fix","evidence_to_record"):
            advice[field]=advice[field][0]
        payload["guidance"]={"g1":advice}
        payload.pop("priorities")
        client.post.return_value = httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": json.dumps(payload)}}]})
        with patch.dict(os.environ, {"AI_PROVIDER": "groq", "GROQ_API_KEY": "test-provider-key"}), patch("app.scan_ai.httpx.AsyncClient", return_value=client):
            result = await scan_ai.analyze_scan(rows, main.sanitize_json)
        client.post.assert_awaited_once()
        sent = client.post.call_args.kwargs["json"]["messages"][1]["content"]
        self.assertNotIn("private-query", sent)
        self.assertNotIn("private-value", sent)
        self.assertNotIn("test-provider-key", sent)
        self.assertEqual(result["status"], "complete")
        self.assertEqual(result["coverage"], {"total_findings": 80, "total_groups": 1, "groups_analyzed": 1})
        self.assertEqual(result["priorities"][0]["title"], "Missing header")
        self.assertEqual(result["schema_version"], 4)
        self.assertEqual(result["guidance"][0]["title"], "Missing header")
        self.assertEqual(result["guidance"][0]["code_examples"][0]["code"], "curl.exe -I 'https://example.test/page0'")
        self.assertIsNone(result["guidance"][0]["code_examples"][0]["file_path"])
        self.assertTrue(all(row.verification == "needs_review" for row in rows))

    async def test_input_is_bounded_and_reports_unanalyzed_groups(self):
        context = scan_ai.build_scan_context([observation(i, f"Finding {i}") for i in range(45)], main.sanitize_json)
        self.assertEqual(context["groups_analyzed"], 10)
        self.assertEqual(context["total_groups"], 45)

    async def test_provider_failure_and_invalid_response_are_explicit(self):
        for response in [httpx.Response(429, text="private provider detail"), httpx.Response(200, json={"choices": []})]:
            client = AsyncMock(); client.__aenter__.return_value = client; client.post.return_value = response
            with patch.dict(os.environ, {"GROQ_API_KEY": "test-provider-key", "AI_PROVIDER": "groq"}), patch("app.scan_ai.httpx.AsyncClient", return_value=client):
                report = await scan_ai.analyze_scan([observation(1)], main.sanitize_json)
            self.assertEqual(report["status"], "failed")
            self.assertNotIn("private provider detail", str(report))

    async def test_missing_key_does_not_contact_provider(self):
        with patch.dict(os.environ, {"GROQ_API_KEY": ""}), patch("app.scan_ai.httpx.AsyncClient") as client:
            report = await scan_ai.analyze_scan([observation(1)], main.sanitize_json)
        self.assertEqual(report["status"], "unavailable")
        client.assert_not_called()

    def test_code_examples_reject_invented_scope_and_unwarranted_fixes(self):
        example={"kind":"check","code":"curl.exe 'https://example.test/invented'","language":"powershell","where_to_use":"Terminal"}
        group={"sample_urls":["https://example.test/"],"severity":"informational"}
        self.assertEqual(scan_ai.constrain_code_examples([example],group),[])
        self.assertEqual(scan_ai.constrain_code_examples([{**example,"kind":"fix"}],group),[])
        fix={**example,"kind":"fix","language":"json","code":'"headers": []'}
        result=scan_ai.constrain_code_examples([fix],{**group,"severity":"low"})
        self.assertEqual(json.loads(result[0]["code"]),{"headers":[]})
        self.assertIn("Conditional template",result[0]["where_to_use"])
