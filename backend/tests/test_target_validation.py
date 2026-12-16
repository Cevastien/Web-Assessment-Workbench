import os
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from fastapi import HTTPException
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.database import Base
from app.main import TargetRequest, list_targets, validate_target, validate_public_http_url
from app.models import Target

class TargetValidationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(cls.engine)
        cls.sessions = sessionmaker(bind=cls.engine, expire_on_commit=False)

    @classmethod
    def tearDownClass(cls):
        Base.metadata.drop_all(cls.engine)
        cls.engine.dispose()

    def setUp(self):
        self.db = self.sessions()

    def tearDown(self):
        self.db.close()

    def test_requires_explicit_authorization(self):
        target = TargetRequest(name="Test target", url="https://example.test", owner_contact="owner",
                               authorized=False, in_scope=["https://example.test/"])
        with self.assertRaises(HTTPException) as raised:
            validate_target(target, self.db)
        self.assertEqual(raised.exception.status_code, 400)

    def test_custom_target_mode_accepts_public_url_and_keeps_origin_scope(self):
        target = TargetRequest(name="Custom website", url="https://93.184.216.35/", owner_contact="owner",
                               authorized=True, in_scope=["https://93.184.216.35/"])
        with patch.dict(os.environ, {"ALLOW_CUSTOM_TARGETS": "true"}):
            result = validate_target(target, self.db)
            self.assertTrue(result["valid"])
            self.db.delete(self.db.get(Target, result["target"]["id"]))
            self.db.commit()
            target.in_scope = ["https://1.1.1.1/"]
            with self.assertRaises(HTTPException) as raised:
                validate_target(target, self.db)
            self.assertEqual(raised.exception.status_code, 422)

    def test_blocks_localhost_and_loopback(self):
        for url in ("http://localhost", "http://127.0.0.1"):
            with self.subTest(url=url), self.assertRaises(HTTPException):
                validate_public_http_url(url)

    def test_requires_scope_to_match_target_host(self):
        target = TargetRequest(name="Test target", url="https://93.184.216.34", owner_contact="owner",
                               authorized=True, in_scope=["https://1.1.1.1/"])
        with self.assertRaises(HTTPException) as raised:
            validate_target(target, self.db)
        self.assertEqual(raised.exception.status_code, 422)

    def test_requires_scope_to_match_scheme_and_port(self):
        target = TargetRequest(name="Test target", url="https://93.184.216.34", owner_contact="owner",
                               authorized=True, in_scope=["http://93.184.216.34/"])
        with self.assertRaises(HTTPException) as raised:
            validate_target(target, self.db)
        self.assertEqual(raised.exception.status_code, 422)

    def test_persists_authorized_target_with_matching_scope(self):
        target = TargetRequest(name="Contnental", url="https://contnental-gym.vercel.app", owner_contact="owner",
                               authorized=True, in_scope=["https://contnental-gym.vercel.app/"])
        with patch("app.main.validate_public_http_url", side_effect=lambda value: value):
            result = validate_target(target, self.db)
        self.assertTrue(result["valid"])
        self.assertEqual(result["target"]["in_scope"], ["https://contnental-gym.vercel.app/"])
        self.assertEqual(len(self.db.query(__import__("app.models", fromlist=["Target"]).Target).all()), 1)

    def test_rejects_replaced_iota_deployment_domain(self):
        target = TargetRequest(name="Old target", url="https://contnental-fitness-gym-iota.vercel.app", owner_contact="owner",
                               authorized=True, in_scope=["https://contnental-fitness-gym-iota.vercel.app/"])
        with patch("app.main.validate_public_http_url", side_effect=lambda value: value):
            with self.assertRaises(HTTPException) as raised:
                validate_target(target, self.db)
        self.assertEqual(raised.exception.status_code, 422)

    def test_approved_target_precedes_newer_historical_records(self):
        now = datetime.now(timezone.utc)
        hosts = ["site.test", "old.test", "other.site.test"]
        for i, host in enumerate(hosts):
            url = f"https://{host}/"
            self.db.add(Target(id=host, name=host, url=url, owner_contact="owner",
                               in_scope=[url], out_of_scope=[], created_at=now + timedelta(days=i)))
        self.db.flush()
        with patch("app.main.approved_domains", return_value={"site.test"}):
            records = list_targets(self.db)
        self.assertEqual([record["id"] for record in records],
                         ["site.test", "other.site.test", "old.test"])

if __name__ == "__main__":
    unittest.main()
