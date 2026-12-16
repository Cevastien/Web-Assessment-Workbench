import os
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import local_auth, main
from app.database import Base


class LocalAdminTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.password = "A-test-password-long-enough"
        self.hash = local_auth.password_hash(self.password)
        self.env = patch.dict(os.environ, {"AUTH_MODE": "local", "AUTH_SESSION_SECRET": "a" * 48,
            "LOCAL_ADMIN_USERNAME": "admin", "LOCAL_ADMIN_PASSWORD_HASH": self.hash,
            "FRONTEND_ORIGINS": "http://localhost:3000", "AUTH_COOKIE_SECURE": "false"})
        self.env.start()
        def dependency():
            with self.sessions() as db:
                yield db
        main.app.dependency_overrides[main.get_db] = dependency
        self.client = TestClient(main.app, base_url="http://localhost:3000")
        local_auth._attempts.clear()

    def tearDown(self):
        self.client.close()
        main.app.dependency_overrides.clear()
        self.env.stop()
        local_auth._attempts.clear()
        self.engine.dispose()

    def login(self, password=None):
        return self.client.post("/auth/local/login", headers={"Origin": "http://localhost:3000"},
                                json={"username": "admin", "password": password or self.password})

    def test_password_hash_is_salted_and_never_plaintext(self):
        self.assertNotEqual(self.hash, local_auth.password_hash(self.password))
        self.assertNotIn(self.password, self.hash)

    def test_admin_login_creates_http_only_session_and_logout_revokes_browser_cookie(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["role"], "admin")
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        self.assertNotIn(self.password, response.text)
        session = self.client.get("/auth/session").json()
        self.assertTrue(session["authenticated"])
        self.assertEqual(session["provider"], "local")
        self.assertEqual(self.client.get("/targets").status_code, 200)
        self.client.post("/auth/logout", headers={"Origin": "http://localhost:3000"})
        self.assertFalse(self.client.get("/auth/session").json()["authenticated"])

    def test_wrong_password_and_untrusted_origins_are_rejected(self):
        self.assertEqual(self.login("incorrect-password").status_code, 401)
        response = self.client.post("/auth/local/login", headers={"Origin": "http://untrusted.test"}, json={"username": "admin", "password": self.password})
        self.assertEqual(response.status_code, 403)

    def test_attempts_are_rate_limited(self):
        for _ in range(10):
            self.assertEqual(self.login("incorrect-password").status_code, 401)
        self.assertEqual(self.login().status_code, 429)

    def test_password_rotation_invalidates_existing_session(self):
        self.login()
        with patch.dict(os.environ, {"LOCAL_ADMIN_PASSWORD_HASH": local_auth.password_hash("a-different-test-password")}):
            self.assertFalse(self.client.get("/auth/session").json()["authenticated"])

    def test_github_login_is_disabled_in_local_admin_mode(self):
        self.assertEqual(self.client.post("/auth/github/complete", json={}).status_code, 410)
