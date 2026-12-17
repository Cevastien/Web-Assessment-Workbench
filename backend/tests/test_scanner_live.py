"""Opt-in test against an isolated ZAP daemon and the checked-in local fixture.

Set ZAP_INTEGRATION_URL, ZAP_API_KEY and ENABLE_TRAINING_LAB=true, with the
fixture served at http://juice-shop:3000 inside the scanner's Docker network.
No public website is contacted by this test.
"""
import os
import unittest
import uuid
from unittest.mock import AsyncMock, patch

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main
from app.scan_ai import analyze_scan
from app.database import Base
from app.models import Finding, Scan, Target


@unittest.skipUnless(os.getenv("ZAP_INTEGRATION_URL"), "Requires isolated local ZAP integration environment")
class LiveScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_crawl_discovers_pages_saves_evidence_and_excludes_private_path(self):
        engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(engine)
        sessions = sessionmaker(bind=engine, expire_on_commit=False)
        scan_id = str(uuid.uuid4())
        live_ai = os.getenv("LIVE_AI_INTEGRATION") == "true"
        ai_call = AsyncMock(wraps=analyze_scan) if live_ai else AsyncMock(return_value={"status":"unavailable", "detail":"Scanner-only integration test"})
        try:
            with sessions() as db:
                target = Target(id=str(uuid.uuid4()), name="Local fixture", url="http://juice-shop:3000/",
                                in_scope=["http://juice-shop:3000/"], out_of_scope=["http://juice-shop:3000/private"],
                                owner_contact="Local test", authorization_confirmed=True)
                db.add(target)
                db.add(Scan(id=scan_id, target_id=target.id, source="OWASP ZAP API scan", status="running",
                            configuration={"max_depth": 2, "max_children": 10,
                                           "nmap_scan": os.getenv("FOUR_TOOL_INTEGRATION") == "true",
                                           "active_scan": os.getenv("FOUR_TOOL_INTEGRATION") == "true",
                                           "directory_scan": os.getenv("FIVE_TOOL_INTEGRATION") == "true"}, raw_output={}))
                db.commit()
            with patch("app.main.SessionLocal", sessions), patch("app.scan_ai.analyze_scan", new=ai_call), patch.dict(os.environ, {
                "ZAP_BASE_URL": os.environ["ZAP_INTEGRATION_URL"], "ENABLE_TRAINING_LAB": "true", "ZAP_API_HOST_HEADER": "zap",
            }):
                await main.run_passive_zap_scan(scan_id)
            with sessions() as db:
                scan = db.get(Scan, scan_id)
                self.assertEqual(scan.status, "complete", scan.raw_output)
                endpoints = scan.raw_output["discovered_endpoints"]
                self.assertIn("http://juice-shop:3000/about.html", endpoints)
                self.assertIn("http://juice-shop:3000/contact.html", endpoints)
                self.assertFalse(any("/private" in url for url in endpoints))
                findings = db.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
                self.assertGreater(len(findings), 0)
                self.assertTrue(all(item.verification == "needs_review" for item in findings))
                self.assertTrue(all(item.url.startswith("http://juice-shop:3000/") for item in findings))
                self.assertTrue(any(item.scanner_observation.get("pluginId") for item in findings))
                if os.getenv("FOUR_TOOL_INTEGRATION") == "true":
                    tools = scan.raw_output["tool_results"]
                    self.assertEqual(len(tools), 6)
                    self.assertTrue(all(tools[key]["status"] == "complete" for key in ("crawler", "nmap", "zap", "sqli")), tools)
                    self.assertGreater(tools["nmap"]["findings"], 0)
                    self.assertGreater(tools["sqli"]["findings"], 0)
                    if os.getenv("FIVE_TOOL_INTEGRATION") == "true":
                        self.assertEqual(tools["dir_bruter"]["status"], "complete", tools)
                        self.assertGreater(tools["dir_bruter"]["findings"], 0)
                    print("Real scanner validation:", {name: {"status": value["status"], "findings": value["findings"]} for name,value in tools.items()})
                if live_ai:
                    self.assertEqual(scan.raw_output["ai_report"]["status"], "complete", scan.raw_output["ai_report"])
                    print("Real AI validation:", scan.raw_output["ai_report"]["status"], {k:v for k,v in scan.raw_output.get("ai_confidence",{}).items() if k in {"status","failure_code","detail","coverage"}})
                print(f"Real ZAP validation: {len(endpoints)} URLs, {len(findings)} recorded observations")
        finally:
            engine.dispose()
