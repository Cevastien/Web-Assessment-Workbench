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
from app.main import analyze_finding
from app.models import Finding, Scan, Target


class StubGroqResponse:
    status_code = 200
    is_success = True

    def __init__(self, content):
        self.content = content

    def json(self):
        return {"choices": [{"finish_reason": "stop", "message": {"content": self.content}}]}


class StubGroqClient:
    calls = []
    content = ""

    def __init__(self, **_kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def post(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return StubGroqResponse(self.content)


class SavedGroqAssessmentTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine, expire_on_commit=False)()
        self.target = Target(id=str(uuid.uuid4()), name="Contnental", url="https://contnental-fitness-gym-iota.vercel.app/register",
                             owner_contact="owner", in_scope=["https://contnental-fitness-gym-iota.vercel.app/"], out_of_scope=[])
        self.scan = Scan(id=str(uuid.uuid4()), target_id=self.target.id, source="OWASP ZAP JSON import", status="complete",
                         configuration={"repository_identity": "earljonas/contnental-gym", "repository_branch": "main"}, raw_output={})
        self.finding = Finding(
            id=str(uuid.uuid4()), scan_id=self.scan.id, title="Re-examine Cache-control Directives",
            url="https://contnental-fitness-gym-iota.vercel.app/register", target_url="https://contnental-fitness-gym-iota.vercel.app/register",
            category="Cache Management", scanner_severity="informational", risk_level="Informational",
            description="The report identifies a Cache-Control directive.", remediation="Review cache policy.", evidence="",
            classification={}, scanner_observation={"alert": "Re-examine Cache-control Directives", "risk": "Informational",
                                                    "confidence": "Medium", "url": "https://contnental-fitness-gym-iota.vercel.app/register",
                                                    "solution": "Review the Cache-Control policy."},
        )
        self.session.add_all([self.target, self.scan, self.finding])
        self.session.commit()

    def tearDown(self):
        self.session.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_one_stubbed_groq_call_saves_the_cache_directives_assessment(self):
        StubGroqClient.calls = []
        StubGroqClient.content = json.dumps({
            "explanation": "This alert concerns the cache policy returned by the register route.",
            "why_it_matters": "A shared cache can retain responses beyond their intended lifetime.",
            "possible_impact": "The report alone does not establish that sensitive content was cached.",
            "evidence_assessment": "possible",
            "evidence_reasoning": "ZAP names a Cache-Control directive but includes no response sample.",
            "suggested_severity": "Informational",
            "reasoning": "The imported ZAP risk is informational.",
            "fix_status": "NO_FIX",
            "exact_file_path": "",
            "copy_paste_code": "",
            "fix_instructions": [],
            "investigation_steps": ["Review the response cache policy for this endpoint."],
            "verification_step": "Inspect the register document response's Cache-Control header.",
        })
        request = Request({"type": "http", "http_version": "1.1", "method": "POST", "scheme": "http",
                           "path": f"/findings/{self.finding.id}/analyze", "raw_path": b"/analyze", "query_string": b"",
                           "headers": [(b"cookie", b"assessment_session=stub")], "server": ("test", 80), "client": ("test", 1),
                           "root_path": ""})

        async def unverified_context(_url, _target, **_kwargs):
            return {"repository": "Contnental Fitness Gym", "repository_identity": "earljonas/contnental-gym",
                    "branch": "main", "context_status": "UNVERIFIED", "repository_status": "UNVERIFIED repository",
                    "matching_source_found": False, "context_error": "No test GitHub session was supplied."}

        with patch.dict("os.environ", {"GROQ_API_KEY": "stub-groq-key", "AI_PROVIDER": "groq"}), \
             patch("app.main.request_identity", return_value={"email": "tester@example.edu", "surname": "Tester"}), \
             patch("app.main.build_repository_context", side_effect=unverified_context), \
             patch("app.main.httpx.AsyncClient", StubGroqClient):
            result = asyncio.run(analyze_finding(self.finding.id, request, None, self.session))

        saved = self.session.get(Finding, self.finding.id)
        self.assertEqual(len(StubGroqClient.calls), 1)
        self.assertEqual(StubGroqClient.calls[0][1]["json"]["max_completion_tokens"], 4096)
        self.assertEqual(saved.ai_analysis["provider"], "Groq")
        self.assertEqual(saved.ai_analysis["result"]["explanation"], "This alert concerns the cache policy returned by the register route.")
        self.assertEqual(saved.ai_analysis["result"]["fix_status"], "NO_FIX")
        self.assertEqual(result["repository_context_status"], "UNVERIFIED")


if __name__ == "__main__":
    unittest.main()
