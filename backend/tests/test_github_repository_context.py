import asyncio
import base64
import unittest
from unittest.mock import AsyncMock, patch
from urllib.parse import unquote

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from starlette.requests import Request

from app.database import Base
from app.github_oauth import decrypt_github_token, encrypt_github_token
from app.main import GithubConnectionRequest, github_connect, refresh_finding_repository_context
from app.models import Finding, GithubConnection, Scan, Target
from app.target_repository import build_repository_context


COMMIT = "a" * 40


class StubResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class StubGithubClient:
    calls = []
    files = {
        "app/(auth)/register/page.tsx": "export default function RegisterPage() {\n  return <form action='/register'>Sign up</form>;\n}\n",
        "package.json": '{"name":"contnental-gym"}',
    }

    def __init__(self, **kwargs):
        self.headers = kwargs.get("headers", {})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs, self.headers))
        if url.endswith("/repos/earljonas/contnental-gym"):
            return StubResponse({"full_name": "earljonas/contnental-gym"})
        if url.endswith(f"/git/commits/{COMMIT}"):
            return StubResponse({"sha": COMMIT})
        if url.endswith(f"/git/trees/{COMMIT}"):
            return StubResponse({"tree": [
                {"path": path, "type": "blob", "size": len(content.encode())}
                for path, content in self.files.items()
            ]})
        if "/contents/" in url:
            path = unquote(url.split("/contents/", 1)[1])
            content = self.files.get(path)
            if content is None:
                return StubResponse({"message": "not found"}, 404)
            encoded = base64.b64encode(content.encode()).decode()
            return StubResponse({"content": encoded})
        raise AssertionError(f"Unexpected GitHub API request: {url}")


class GithubRepositoryContextTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.session = sessionmaker(bind=self.engine, expire_on_commit=False)()

    def tearDown(self):
        self.session.close()
        Base.metadata.drop_all(self.engine)
        self.engine.dispose()

    def test_github_connect_persists_encrypted_token_for_signed_in_user(self):
        request = Request({"type": "http", "method": "POST", "scheme": "https", "path": "/auth/github/connect",
                           "headers": [(b"cookie", b"assessment_session=valid"), (b"x-auth-bridge", b"bridge")],
                           "query_string": b"", "server": ("test", 443), "client": ("test", 1), "root_path": ""})
        verified = {"login": "tester", "repository_identity": "earljonas/contnental-gym", "branch": "main", "commit_sha": COMMIT}
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}), \
             patch("app.main.auth_configuration", return_value={"secret": "bridge"}), \
             patch("app.main.session_identity", return_value={"email": "tester@umindanao.edu.ph", "surname": "Tester"}), \
             patch("app.main.verify_github_repository", new=AsyncMock(return_value=verified)) as verify:
            result = asyncio.run(github_connect(GithubConnectionRequest(access_token="github-token-for-test-123456789"), request, self.session))
            row = self.session.get(GithubConnection, "tester@umindanao.edu.ph")
            self.assertEqual(result["status"], "connected")
            self.assertEqual(verify.call_args.args[1:], ("earljonas", "contnental-gym", "main"))
            self.assertIsNotNone(row)
            self.assertNotEqual(row.encrypted_access_token, "github-token-for-test-123456789")
            self.assertEqual(decrypt_github_token(row.encrypted_access_token), "github-token-for-test-123456789")

    def test_context_fetch_uses_saved_token_pinned_commit_and_numbered_matching_route(self):
        StubGithubClient.calls = []
        with patch("app.target_repository.httpx.AsyncClient", StubGithubClient):
            context = asyncio.run(build_repository_context(
                "https://contnental-gym.vercel.app/register", github_token="saved-github-token",
                branch="main", pinned_commit_sha=COMMIT,
            ))
        self.assertEqual(context["context_status"], "MATCHED")
        self.assertEqual(context["repository_identity"], "earljonas/contnental-gym")
        self.assertEqual(context["source_commit"], COMMIT)
        excerpt = context["matching_source_files"]["app/(auth)/register/page.tsx"]
        self.assertIn("1: export default function RegisterPage()", excerpt)
        self.assertTrue(any(call[2].get("Authorization") == "Bearer saved-github-token" for call in StubGithubClient.calls))
        self.assertTrue(any(call[0].endswith(f"/git/trees/{COMMIT}") for call in StubGithubClient.calls))

    def test_finding_endpoint_persists_repository_match_and_code_lines(self):
        target = Target(id="target-1", name="Contnental", url="https://contnental-gym.vercel.app/register",
                        owner_contact="owner", in_scope=["https://contnental-gym.vercel.app/"], out_of_scope=[])
        scan = Scan(id="scan-1", target_id=target.id, source="OWASP ZAP JSON import", status="complete",
                    configuration={}, raw_output={})
        finding = Finding(id="finding-1", scan_id=scan.id, title="Missing header",
                          url="https://contnental-gym.vercel.app/register", target_url="https://contnental-gym.vercel.app/register",
                          category="Security configuration", scanner_severity="Medium", description="",
                          remediation="", evidence="", classification={}, scanner_observation={})
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}):
            encrypted_token = encrypt_github_token("saved-github-token")
        connection = GithubConnection(user_email="tester@umindanao.edu.ph", github_login="tester",
                                      repository_identity="earljonas/contnental-gym", branch="main", commit_sha=COMMIT,
                                      encrypted_access_token=encrypted_token)
        self.session.add_all([target, scan, finding, connection])
        self.session.commit()
        request = Request({"type": "http", "method": "POST", "scheme": "https", "path": "/findings/finding-1/repository-context",
                           "headers": [], "query_string": b"", "server": ("test", 443), "client": ("test", 1), "root_path": ""})
        context = {"context_status": "MATCHED", "repository_status": "Matched",
                   "repository_identity": "earljonas/contnental-gym", "branch": "main", "source_commit": COMMIT,
                   "route": "/register", "scan_timestamp": "2026-12-15T00:00:00Z",
                   "matching_source_files": {"app/(auth)/register/page.tsx": "1: export default function RegisterPage() {\n2:   return <form />;\n3: }"}}
        async def matching_context(*_args, **kwargs):
            self.assertEqual(kwargs["github_token"], "saved-github-token")
            self.assertEqual(kwargs["pinned_commit_sha"], COMMIT)
            return context
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}), \
             patch("app.main.request_identity", return_value={"email": "tester@umindanao.edu.ph", "surname": "Tester"}), \
             patch("app.main.build_repository_context", side_effect=matching_context):
            result = asyncio.run(refresh_finding_repository_context(finding.id, request, self.session))
        saved = self.session.get(Finding, finding.id)
        self.assertEqual(saved.repository_context["status"], "MATCHED")
        self.assertEqual(result["repository_identity"], "earljonas/contnental-gym")
        self.assertEqual(result["repository_context"]["files"][0]["path"], "app/(auth)/register/page.tsx")
        self.assertTrue(result["repository_context"]["files"][0]["lines"][0].startswith("1:"))


if __name__ == "__main__":
    unittest.main()
