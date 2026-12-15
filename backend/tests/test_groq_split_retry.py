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
from app.main import GroqSectionRequest, review_finding_section
from app.models import Finding, Scan, Target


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

    def test_each_split_action_retries_truncated_json_and_saves_valid_output(self):
        request = Request({"type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
                           "path": f"/findings/{self.finding.id}/review/check", "raw_path": b"/review/check",
                           "query_string": b"", "headers": [], "server": ("test", 80),
                           "client": ("test", 1), "root_path": ""})
        zap = {"title": self.finding.title, "rule_id": "rule", "risk": "Medium",
               "url": "https://example.test/path", "method": "GET", "evidence": "Observed evidence"}
        context = {"repository_status": "UNVERIFIED repository", "context_status": "UNVERIFIED",
                   "repository_file_paths": [], "context_files": {}}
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
                     patch("app.main._collect_groq_review_context", return_value=None) as collect, \
                     patch("app.main.httpx.AsyncClient", StubGroqClient), \
                     patch("app.main.finding_payload", side_effect=lambda finding, _db: {"ai_review_sections": finding.ai_review_sections}):
                    async def context_result(*_args, **_kwargs):
                        return zap, context, live
                    collect.side_effect = context_result
                    returned = asyncio.run(review_finding_section(
                        self.finding.id, section, GroqSectionRequest(refresh=True), request, self.session
                    ))
                self.assertEqual(len(StubGroqClient.calls), 2)
                self.assertEqual(StubGroqClient.calls[0][1]["json"]["max_completion_tokens"], 1400)
                retry_body = StubGroqClient.calls[1][1]["json"]
                self.assertEqual(retry_body["max_completion_tokens"], 1900)
                self.assertEqual(retry_body["reasoning_effort"], "low")
                self.assertEqual(returned["ai_review_sections"][section]["summary"], "A concise, evidence-based review.")
                self.assertEqual(self.finding.ai_review_sections[section]["provider"], "Groq")


if __name__ == "__main__":
    unittest.main()
