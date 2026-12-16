import asyncio
import json
import unittest
import uuid
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from app.database import Base
from app.main import GroqSectionRequest, _collect_groq_review_context, live_response_headers_for_url, review_finding_section
from app.models import Finding, GithubConnection, Scan, Target


class StubResponse:
    status_code = 200
    is_success = True

    def __init__(self, content, finish_reason="stop"):
        self.content = content
        self.finish_reason = finish_reason

    def json(self):
        return {"choices": [{"finish_reason": self.finish_reason, "message": {"content": self.content}}]}


class StubGroqClient:
    calls = []
    responses = []

    def __init__(self, **_kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.responses.pop(0)


class GroqSplitRetryTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        self.engine = engine
        Base.metadata.create_all(engine)
        self.session = sessionmaker(bind=engine, expire_on_commit=False)()
        self.target = Target(id=str(uuid.uuid4()), name="Assessment", url="https://example.test/",
                             owner_contact="owner", in_scope=["https://example.test/"], out_of_scope=[])
        self.scan = Scan(id=str(uuid.uuid4()), target_id=self.target.id, source="OWASP ZAP JSON import",
                         status="complete", configuration={}, raw_output={})
        self.finding = Finding(
            id=str(uuid.uuid4()), scan_id=self.scan.id, title="Finding under review",
            url="https://example.test/path", target_url="https://example.test/path",
            category="Security finding", scanner_severity="Medium", risk_level="Medium",
            description="A finding description.", remediation="Review the behavior.", evidence="",
            classification={}, scanner_observation={"alert": "Finding under review", "risk": "Medium",
                                                     "url": "https://example.test/path", "description": "A finding description."},
        )
        self.session.add_all([self.target, self.scan, self.finding])
        self.session.commit()

    def tearDown(self):
        self.session.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def _add_connection(self):
        self.session.add(GithubConnection(
            user_email="reviewer@example.test", github_login="reviewer",
            encrypted_access_token="unused", repository_identity="example/test",
            branch="main", commit_sha="a" * 40,
        ))
        self.session.commit()

    @patch("app.main.live_response_headers_for_url", return_value={"status": "unavailable"})
    @patch("app.main.request_identity", return_value={"email": "reviewer@example.test"})
    def test_check_skips_github_and_keeps_existing_evidence(self, _identity, _live):
        self._add_connection()
        self.finding.repository_context = {"status": "MATCHED", "files": [{"path": "example"}]}
        with patch("app.main.decrypt_github_token") as decrypt, \
             patch("app.main.refresh_stale_github_repository_pin") as refresh, \
             patch("app.main.build_repository_context") as build:
            _, context, _ = asyncio.run(_collect_groq_review_context(
                self.finding, None, self.session, include_repository=False))
        decrypt.assert_not_called()
        refresh.assert_not_awaited()
        build.assert_not_awaited()
        self.assertEqual(context, {})
        self.assertEqual(self.finding.repository_context["status"], "MATCHED")

    @patch("app.main.live_response_headers_for_url", return_value={"status": "unavailable"})
    @patch("app.main.request_identity", return_value={"email": "reviewer@example.test"})
    @patch("app.main.decrypt_github_token", return_value="mock")
    def test_pin_failure_does_not_forward_token_or_block_review(self, _decrypt, _identity, _live):
        self._add_connection()
        with patch("app.main.repository_config", side_effect=ValueError("invalid binding")), \
             patch("app.main.build_repository_context") as build:
            zap, context, _ = asyncio.run(_collect_groq_review_context(self.finding, None, self.session))
        build.assert_not_awaited()
        self.assertEqual(zap["title"], self.finding.title)
        self.assertEqual(context["context_status"], "UNVERIFIED")
        self.assertEqual(self.finding.repository_context["files"], [])

    def test_missing_allowlist_does_not_make_network_request(self):
        with patch("app.main.approved_domains", side_effect=OSError()), \
             patch("app.main.httpx.AsyncClient") as client:
            result = asyncio.run(live_response_headers_for_url(self.finding.url))
        self.assertEqual(result["status"], "unavailable")
        client.assert_not_called()

    @patch("app.main.live_response_headers_for_url", return_value={"status": "unavailable"})
    @patch("app.main.request_identity", return_value={"email": "reviewer@example.test"})
    def test_slow_repository_does_not_block_or_disconnect_review(self, _identity, _live):
        self._add_connection()

        async def stalled_read(*args, **kwargs):
            await asyncio.Event().wait()

        with patch("app.main.REPOSITORY_TIMEOUT_SECONDS", 0.01), \
             patch("app.main.decrypt_github_token", return_value="mock"), \
             patch("app.main.refresh_stale_github_repository_pin", return_value="mock"), \
             patch("app.main.build_repository_context", side_effect=stalled_read) as build:
            zap, context, _ = asyncio.run(asyncio.wait_for(
                _collect_groq_review_context(self.finding, None, self.session), timeout=1))
        build.assert_awaited_once()
        self.assertEqual(context["context_status"], "UNVERIFIED")
        self.assertIn("timed out", context["context_error"])
        self.assertEqual(zap["title"], self.finding.title)
        self.assertEqual(self.session.get(GithubConnection, "reviewer@example.test").connection_status, "connected")

    def test_each_split_action_retries_truncated_json_and_saves_valid_output(self):
        request = Request({"type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
                           "path": f"/findings/{self.finding.id}/review/check", "raw_path": b"/review/check",
                           "query_string": b"", "headers": [], "server": ("test", 80),
                           "client": ("test", 1), "root_path": ""})
        live = {"status": "available", "status_code": 200, "headers": {"cache-control": "public"}}
        valid_output = json.dumps({"summary": "A concise, evidence-based review.",
                                   "steps": ["Inspect the supplied evidence."], "expected_result": "Compare the observation.",
                                   "unverified_reason": "Human verification is still needed.",
                                   "proposal_status": "unverified"})

        for section in ("explain", "check", "fix"):
            with self.subTest(section=section):
                StubGroqClient.calls = []
                StubGroqClient.responses = [
                    StubResponse('{"summary":"unfinished', finish_reason="length"),
                    StubResponse(valid_output),
                ]
                with patch.dict("os.environ", {"GROQ_API_KEY": "stub-groq-key", "AI_PROVIDER": "groq"}), \
                     patch("app.main.request_identity", return_value={"email": "reviewer@example.test"}), \
                     patch("app.main.live_response_headers_for_url", return_value=live), \
                     patch("app.main.build_repository_context", side_effect=OSError("offline")) as build, \
                     patch("app.main.httpx.AsyncClient", StubGroqClient), \
                     patch("app.main.finding_payload", side_effect=lambda finding, _db: {"ai_review_sections": finding.ai_review_sections}):
                    returned = asyncio.run(review_finding_section(
                        self.finding.id, section, GroqSectionRequest(refresh=True), request, self.session
                    ))
                self.assertEqual(build.await_count, 0 if section == "check" else 1)
                self.assertEqual(len(StubGroqClient.calls), 2)
                self.assertEqual(StubGroqClient.calls[0][1]["json"]["max_completion_tokens"], 1400)
                retry_body = StubGroqClient.calls[1][1]["json"]
                self.assertEqual(retry_body["max_completion_tokens"], 1900)
                self.assertEqual(retry_body["reasoning_effort"], "low")
                self.assertEqual(returned["ai_review_sections"][section]["summary"], "A concise, evidence-based review.")
                self.assertEqual(self.finding.ai_review_sections[section]["provider"], "Groq")


if __name__ == "__main__":
    unittest.main()
