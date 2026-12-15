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
from app.main import GithubConnectionRequest, GithubLoginRequest, github_connect, github_login, refresh_finding_repository_context, refresh_stale_github_repository_pin, session_identity
from app.models import Finding, GithubConnection, Scan, Target
from app.target_repository import build_repository_context


COMMIT = "a" * 40


class StubResponse:
    def __init__(self, payload, status_code=200):
        self._payload = payload
        self.status_code = status_code

    def json(self):
        return self._payload

    @property
    def is_success(self):
        return 200 <= self.status_code < 300

    def raise_for_status(self):
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")


class StubGithubClient:
    calls = []
    files = {
        "app/page.tsx": "export default function HomePage() { return <main>Home</main>; }\n",
        "app/login/page.tsx": "import { sessionToken } from './session';\nexport default function LoginPage() { return <main>Login</main>; }\n",
        "app/(auth)/register/page.tsx": "export default function RegisterPage() {\n  return <form action='/register'>Sign up</form>;\n}\n",
        "app/admin/page.tsx": "export default function AdminPage() { return <main>Admin</main>; }\n",
        "app/api/v1/health/route.ts": "export async function GET() { return Response.json({ ok: true }); }\n",
        "app/layout.tsx": "export default function RootLayout({ children }) { return <html>{children}</html>; }\n",
        "middleware.ts": "export function middleware(request) { return Response.next(); }\n",
        "app/login/session.ts": "export const sessionToken = 'ghp_abcdefghijklmnopqrstuvwxyz0123456789';\nGROQ_API_KEY = 'sensitive-test-key';\nconst githubAccessToken = 'should-not-appear';\n",
        "package.json": '{"name":"contnental-gym"}',
        "package-lock.json": '{"lockfileVersion":3}',
        "keys/deploy.pem": "-----BEGIN PRIVATE KEY-----\nprivate test key\n-----END PRIVATE KEY-----",
        "tsconfig.json": '{"compilerOptions":{"paths":{"@/*":["./*"]}}}',
        "next.config.mjs": "export default { poweredByHeader: false };\n",
        "README.md": "Target app project instructions.\n",
        "public/site.woff2": "binary font contents",
        "app/login/large-helper.ts": "x" * 33_000,
    }

    def __init__(self, **kwargs):
        self.headers = kwargs.get("headers", {})

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def get(self, url, **kwargs):
        self.calls.append((url, kwargs, self.headers))
        if url.endswith("/repos/Cevastien/contnental-gym"):
            return StubResponse({"full_name": "Cevastien/contnental-gym"})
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


class StubOAuthClient:
    def __init__(self, **_kwargs): pass
    async def __aenter__(self): return self
    async def __aexit__(self, *_args): return None
    async def post(self, *_args, **_kwargs): return StubResponse({"access_token": "github-token-for-test-123456789"})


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
        verified = {"login": "tester", "repository_identity": "Cevastien/contnental-gym", "branch": "main", "commit_sha": COMMIT}
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}), \
             patch("app.main.auth_configuration", return_value={"secret": "bridge"}), \
             patch("app.main.session_identity", return_value={"email": "tester@umindanao.edu.ph", "surname": "Tester"}), \
             patch("app.main.verify_github_repository", new=AsyncMock(return_value=verified)) as verify:
            result = asyncio.run(github_connect(GithubConnectionRequest(access_token="github-token-for-test-123456789"), request, self.session))
            row = self.session.get(GithubConnection, "tester@umindanao.edu.ph")
            self.assertEqual(result["status"], "connected")
            self.assertEqual(verify.call_args.args[1:], ("Cevastien", "contnental-gym", "main"))
            self.assertIsNotNone(row)
            self.assertNotEqual(row.encrypted_access_token, "github-token-for-test-123456789")
            self.assertEqual(decrypt_github_token(row.encrypted_access_token), "github-token-for-test-123456789")

    def test_github_oauth_creates_session_and_pins_accessible_repository(self):
        request = Request({"type": "http", "method": "POST", "scheme": "https", "path": "/auth/github/complete",
                           "headers": [(b"x-auth-bridge", b"bridge")], "query_string": b"",
                           "server": ("test", 443), "client": ("test", 1), "root_path": ""})
        body = GithubLoginRequest(code="oauth-code-123456", code_verifier="v" * 43,
                                  redirect_uri="https://workbench.test/api/auth/github/callback")
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123",
                                       "GITHUB_CLIENT_ID": "client-id", "GITHUB_CLIENT_SECRET": "client-secret",
                                       "GITHUB_REDIRECT_URI": body.redirect_uri}), \
             patch("app.main.auth_configuration", return_value={"secret": "bridge"}), \
             patch("app.main.httpx.AsyncClient", StubOAuthClient), \
             patch("app.main.github_identity", new=AsyncMock(return_value={"id": 123, "login": "tester", "name": "Test User", "email": "verified@example.com"})), \
             patch("app.main.repository_config", return_value={"github": {"owner": "Cevastien", "repository": "contnental-gym", "branch": "main"}}), \
             patch("app.main.verify_github_repository", new=AsyncMock(return_value={"login": "tester", "repository_identity": "Cevastien/contnental-gym", "branch": "main", "commit_sha": COMMIT})):
            response = asyncio.run(github_login(body, request, self.session))
            result = __import__("json").loads(response.body)
            row = self.session.get(GithubConnection, "verified@example.com")
        self.assertEqual(result["repository_status"], "Matched")
        self.assertEqual(result["commit_sha"], COMMIT)
        self.assertNotIn("access_token", result)
        identity = session_identity(result["session"], {"secret": "bridge"})
        self.assertEqual(identity["provider"], "github")
        self.assertEqual(identity["github_login"], "tester")
        self.assertEqual(row.commit_sha, COMMIT)
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}):
            self.assertEqual(decrypt_github_token(row.encrypted_access_token), "github-token-for-test-123456789")

    def test_github_signin_succeeds_but_marks_repo_unverified_without_access(self):
        request = Request({"type": "http", "method": "POST", "scheme": "https", "path": "/auth/github/complete",
                           "headers": [(b"x-auth-bridge", b"bridge")], "query_string": b"",
                           "server": ("test", 443), "client": ("test", 1), "root_path": ""})
        body = GithubLoginRequest(code="oauth-code-123456", code_verifier="v" * 43,
                                  redirect_uri="https://workbench.test/api/auth/github/callback")
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123",
                                       "GITHUB_CLIENT_ID": "client-id", "GITHUB_CLIENT_SECRET": "client-secret",
                                       "GITHUB_REDIRECT_URI": body.redirect_uri}), \
             patch("app.main.auth_configuration", return_value={"secret": "bridge"}), \
             patch("app.main.httpx.AsyncClient", StubOAuthClient), \
             patch("app.main.github_identity", new=AsyncMock(return_value={"id": 124, "login": "classmate", "name": "Class Mate", "email": ""})), \
             patch("app.main.repository_config", return_value={"github": {"owner": "Cevastien", "repository": "contnental-gym", "branch": "main"}}), \
             patch("app.main.verify_github_repository", new=AsyncMock(side_effect=PermissionError("no access"))):
            response = asyncio.run(github_login(body, request, self.session))
            result = __import__("json").loads(response.body)
            row = self.session.get(GithubConnection, "classmate@github.local")
        self.assertEqual(result["repository_status"], "UNVERIFIED repository")
        self.assertTrue(session_identity(result["session"], {"secret": "bridge"}))
        self.assertEqual(row.connection_status, "unverified")

    def test_context_fetch_uses_saved_token_pinned_commit_and_numbered_matching_route(self):
        StubGithubClient.calls = []
        with patch("app.target_repository.httpx.AsyncClient", StubGithubClient):
            context = asyncio.run(build_repository_context(
                "https://contnental-fitness-gym-iota.vercel.app/register", github_token="saved-github-token",
                branch="main", pinned_commit_sha=COMMIT,
            ))
        self.assertEqual(context["context_status"], "MATCHED")
        self.assertEqual(context["repository_identity"], "Cevastien/contnental-gym")
        self.assertEqual(context["source_commit"], COMMIT)
        excerpt = context["matching_source_files"]["app/(auth)/register/page.tsx"]
        self.assertIn("1: export default function RegisterPage()", excerpt)
        self.assertIn("app/admin/page.tsx", context["repository_file_paths"])
        self.assertIn("middleware.ts", context["repository_file_paths"])
        self.assertTrue(any(call[2].get("Authorization") == "Bearer saved-github-token" for call in StubGithubClient.calls))
        self.assertTrue(any(call[0].endswith(f"/git/trees/{COMMIT}") for call in StubGithubClient.calls))

    def test_legacy_connection_is_re_pinned_to_current_configured_repo(self):
        from types import SimpleNamespace

        connection = SimpleNamespace(
            repository_identity="earljonas/contnental-gym", branch="main", commit_sha=COMMIT,
            github_login="tester", connection_status="connected", updated_at=None,
        )
        db = SimpleNamespace(commit=lambda: None)
        verified = {"login": "tester", "repository_identity": "Cevastien/contnental-gym",
                    "branch": "main", "commit_sha": "b" * 40}
        with patch("app.main.repository_config", return_value={"github": {"owner": "Cevastien", "repository": "contnental-gym", "branch": "main"}}), \
             patch("app.main.verify_github_repository", new=AsyncMock(return_value=verified)) as verify:
            token = asyncio.run(refresh_stale_github_repository_pin(connection, "saved-oauth-token", db))

        verify.assert_awaited_once_with("saved-oauth-token", "Cevastien", "contnental-gym", "main")
        self.assertEqual(token, "saved-oauth-token")
        self.assertEqual(connection.repository_identity, "Cevastien/contnental-gym")
        self.assertEqual(connection.commit_sha, "b" * 40)

    def test_context_maps_home_login_admin_register_and_api_routes(self):
        route_examples = {
            "https://contnental-fitness-gym-iota.vercel.app/": "app/page.tsx",
            "https://contnental-fitness-gym-iota.vercel.app/login": "app/login/page.tsx",
            "https://contnental-fitness-gym-iota.vercel.app/admin": "app/admin/page.tsx",
            "https://contnental-fitness-gym-iota.vercel.app/register": "app/(auth)/register/page.tsx",
            "https://contnental-fitness-gym-iota.vercel.app/api/v1/health": "app/api/v1/health/route.ts",
        }
        for url, expected_file in route_examples.items():
            with self.subTest(url=url), patch("app.target_repository.httpx.AsyncClient", StubGithubClient):
                context = asyncio.run(build_repository_context(url, github_token="saved-github-token",
                                                               branch="main", pinned_commit_sha=COMMIT))
            self.assertEqual(context["context_status"], "MATCHED")
            self.assertIn(expected_file, context["matching_source_files"])

    def test_static_artifact_maps_to_project_config_and_shared_context(self):
        with patch("app.target_repository.httpx.AsyncClient", StubGithubClient):
            context = asyncio.run(build_repository_context(
                "https://contnental-fitness-gym-iota.vercel.app/_next/static/chunks/app.abc123.js",
                github_token="saved-github-token", branch="main", pinned_commit_sha=COMMIT,
            ))
        self.assertTrue(context["static_artifact"])
        self.assertEqual(context["context_status"], "PARTIAL")
        self.assertTrue(context["context_supports_fix"])
        self.assertIn("package.json", context["config_deployment_files"])
        self.assertNotIn("_next/static/chunks/app.abc123.js", context["context_files"])

    def test_context_redacts_secrets_excludes_binaries_and_enforces_size_budget(self):
        with patch("app.target_repository.httpx.AsyncClient", StubGithubClient):
            context = asyncio.run(build_repository_context(
                "https://contnental-fitness-gym-iota.vercel.app/login", github_token="saved-github-token",
                branch="main", pinned_commit_sha=COMMIT,
            ))
        flattened = "\n".join(context["context_files"].values())
        self.assertNotIn("ghp_abcdefghijklmnopqrstuvwxyz0123456789", flattened)
        self.assertNotIn("sensitive-test-key", flattened)
        self.assertNotIn("should-not-appear", flattened)
        self.assertNotIn("public/site.woff2", context["context_files"])
        self.assertNotIn("package-lock.json", context["context_files"])
        self.assertNotIn("keys/deploy.pem", context["repository_file_paths"])
        self.assertNotIn("app/login/large-helper.ts", context["context_files"])
        self.assertLessEqual(context["context_budget"]["chars_included"], context["context_budget"]["max_total_chars"])
        self.assertLessEqual(context["context_budget"]["files_included"], context["context_budget"]["max_files"])

    def test_finding_endpoint_persists_repository_match_and_code_lines(self):
        target = Target(id="target-1", name="Contnental", url="https://contnental-fitness-gym-iota.vercel.app/register",
                        owner_contact="owner", in_scope=["https://contnental-fitness-gym-iota.vercel.app/"], out_of_scope=[])
        scan = Scan(id="scan-1", target_id=target.id, source="OWASP ZAP JSON import", status="complete",
                    configuration={}, raw_output={})
        finding = Finding(id="finding-1", scan_id=scan.id, title="Missing header",
                          url="https://contnental-fitness-gym-iota.vercel.app/register", target_url="https://contnental-fitness-gym-iota.vercel.app/register",
                          category="Security configuration", scanner_severity="Medium", description="",
                          remediation="", evidence="", classification={}, scanner_observation={})
        with patch.dict("os.environ", {"AUTH_SESSION_SECRET": "test-secret-value-that-is-long-enough-123"}):
            encrypted_token = encrypt_github_token("saved-github-token")
        connection = GithubConnection(user_email="tester@umindanao.edu.ph", github_login="tester",
                                      repository_identity="Cevastien/contnental-gym", branch="main", commit_sha=COMMIT,
                                      encrypted_access_token=encrypted_token)
        self.session.add_all([target, scan, finding, connection])
        self.session.commit()
        request = Request({"type": "http", "method": "POST", "scheme": "https", "path": "/findings/finding-1/repository-context",
                           "headers": [], "query_string": b"", "server": ("test", 443), "client": ("test", 1), "root_path": ""})
        context = {"context_status": "MATCHED", "repository_status": "Matched",
                   "repository_identity": "Cevastien/contnental-gym", "branch": "main", "source_commit": COMMIT,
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
        self.assertEqual(result["repository_identity"], "Cevastien/contnental-gym")
        self.assertEqual(result["repository_context"]["files"][0]["path"], "app/(auth)/register/page.tsx")
        self.assertTrue(result["repository_context"]["files"][0]["lines"][0].startswith("1:"))
        self.assertEqual(result["repository_context"]["files"][0]["line_range"], "1-3")
        self.assertIn("2:   return <form />;", result["repository_context"]["files"][0]["snippet"])


if __name__ == "__main__":
    unittest.main()
