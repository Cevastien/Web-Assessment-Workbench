import asyncio
import os
import unittest
import uuid
from unittest.mock import AsyncMock, patch

from fastapi import BackgroundTasks, HTTPException
from starlette.requests import Request
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import main, scanner
from app.database import Base
from app.models import Finding, Scan, Target


class IntegratedScannerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.sessions = sessionmaker(bind=self.engine, expire_on_commit=False)
        self.db = self.sessions()
        self.target = Target(id=str(uuid.uuid4()), name="Controlled target", url="https://93.184.216.34/app",
                             owner_contact="owner", in_scope=["https://93.184.216.34/app"],
                             out_of_scope=[], authorization_confirmed=True)
        self.db.add(self.target)
        self.db.commit()
        self.calls = []
        self.actor = {"email": "assessor@example.test", "surname": "Assessor"}
        self.request = Request({"type": "http", "method": "POST", "path": "/", "headers": []})
        self.patches = [
            patch("app.main.SessionLocal", self.sessions),
            patch("app.main.SCAN_LOCK", asyncio.Lock()),
            patch("app.main.request_identity", return_value=self.actor),
            patch.dict(os.environ, {"ZAP_BASE_URL": "http://scanner:8080", "ZAP_API_KEY": "test-scanner-key"}),
            patch("app.scanner.POLL_SECONDS", 0),
            patch("app.scan_ai.analyze_scan", new=AsyncMock(return_value={"status": "unavailable", "detail": "Test AI not configured"})),
        ]
        for item in self.patches:
            item.start()

    def tearDown(self):
        for item in reversed(self.patches):
            item.stop()
        self.db.close()
        self.engine.dispose()

    async def zap(self, client, path, **params):
        self.calls.append((path, params))
        if path.endswith("/version/"):
            return {"version": "2.test"}
        if path.endswith("/newContext/"):
            return {"contextId": "1"}
        if path.endswith("/scan/"):
            return {"scan": "1"}
        if path.endswith("/status/"):
            return {"status": "100"}
        if path.endswith("/results/"):
            return {"results": [self.target.url, self.target.url + "/login", "https://other.example.test/private"]}
        if path.endswith("/recordsToScan/"):
            return {"recordsToScan": "0"}
        if path.endswith("/alerts/"):
            return {"alerts": [
                {"alert": "Missing header", "url": self.target.url + "/login", "risk": "Low", "pluginId": "10001", "evidence": "Header absent", "solution": "Add header"},
                {"alert": "Outside scope", "url": "https://other.example.test/private", "risk": "High", "pluginId": "10002"},
            ]}
        return {"Result": "OK"}

    async def start(self):
        tasks = BackgroundTasks()
        result = await main.start_passive_scan(self.target.id, main.ScanRequest(), self.request, tasks, self.db)
        self.assertEqual(len(tasks.tasks), 1)
        return result, tasks

    async def test_no_exclusions_still_creates_and_runs_scan_and_saves_real_scoped_results(self):
        with patch("app.scanner.zap_call", side_effect=self.zap):
            result, tasks = await self.start()
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete")
        self.assertEqual(scan.raw_output["progress"], 100)
        self.assertEqual(len(scan.raw_output["discovered_endpoints"]), 2)
        findings = self.db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
        self.assertEqual([row.title for row in findings], ["Missing header"])
        self.assertEqual(findings[0].verification, "needs_review")
        self.assertEqual(findings[0].evidence, "Header absent")
        self.assertIn("/JSON/spider/action/setOptionMaxDepth/", [path for path, _ in self.calls])
        self.assertIn("/JSON/spider/action/setOptionPostForm/", [path for path, _ in self.calls])
        self.assertNotIn("test-scanner-key", str(scan.raw_output))

    async def test_each_registered_scope_seed_is_crawled(self):
        self.target.in_scope = [self.target.url, "https://93.184.216.34/help"]
        self.db.commit()
        with patch("app.scanner.zap_call", side_effect=self.zap):
            _, tasks = await self.start()
            await tasks()
        seeds = [params["url"] for path, params in self.calls if path == "/JSON/spider/action/scan/"]
        self.assertEqual(seeds, self.target.in_scope)

    async def test_ai_runs_after_findings_are_saved_and_persists_one_scan_report(self):
        async def analyze(findings, sanitize):
            self.assertEqual(len(findings), 1)
            self.assertEqual(findings[0].verification, "needs_review")
            return {"status": "complete", "summary": "Review this scan's header configuration.", "priorities": []}
        with patch("app.scanner.zap_call", side_effect=self.zap), patch("app.scan_ai.analyze_scan", new=AsyncMock(side_effect=analyze)) as ai:
            result, tasks = await self.start()
            await tasks()
        ai.assert_awaited_once()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete")
        self.assertEqual(scan.raw_output["tool_results"]["ai"]["status"], "complete")
        self.assertIn("header configuration", scan.raw_output["ai_report"]["summary"])

    async def test_crawler_only_skips_passive_checks_and_findings(self):
        tasks = BackgroundTasks()
        with patch("app.scanner.zap_call", side_effect=self.zap):
            result = await main.start_passive_scan(self.target.id, main.ScanRequest(passive_scan=False), self.request, tasks, self.db)
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete")
        self.assertEqual(scan.raw_output["tool_results"]["zap"]["status"], "skipped")
        self.assertEqual(self.db.scalars(select(Finding)).all(), [])
        paths = [path for path, _ in self.calls]
        self.assertIn("/JSON/pscan/action/disableAllScanners/", paths)
        self.assertNotIn("/JSON/pscan/action/enableAllScanners/", paths)

    async def test_quick_runs_nmap_and_passive_zap_without_active_tools(self):
        tasks = BackgroundTasks()
        config = main.ScanRequest(scan_type="quick", nmap_scan=True)
        with patch("shutil.which", return_value="nmap"), patch("app.network_scan.scan_web_ports", new=AsyncMock(return_value={"ports": [], "ports_requested": [80,443], "alerts": []})), patch("app.scanner.zap_call", side_effect=self.zap):
            result = await main.start_passive_scan(self.target.id, config, self.request, tasks, self.db)
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete", scan.raw_output)
        tools = scan.raw_output["tool_results"]
        self.assertTrue(all(tools[key]["status"] == "complete" for key in ("crawler", "nmap", "zap")))
        self.assertEqual(tools["sqli"]["status"], "skipped")
        self.assertEqual(tools["dir_bruter"]["status"], "skipped")
        self.assertNotIn("/JSON/ascan/action/scan/", [path for path, _ in self.calls])

    async def test_invalid_tool_combinations_are_rejected_before_scanner_contact(self):
        for config in (main.ScanRequest(passive_scan=False, active_scan=True), main.ScanRequest(scan_type="quick", nmap_scan=False), main.ScanRequest(scan_type="quick", directory_scan=True)):
            with patch("app.scanner.zap_call", new_callable=AsyncMock) as zap:
                with self.assertRaises(HTTPException) as error:
                    await main.start_passive_scan(self.target.id, config, self.request, BackgroundTasks(), self.db)
                self.assertEqual(error.exception.status_code, 400)
                zap.assert_not_awaited()

    async def test_missing_authorization_is_rejected_before_contacting_scanner(self):
        self.target.authorization_confirmed = False
        self.db.commit()
        with patch("app.scanner.zap_call", new_callable=AsyncMock) as zap:
            with self.assertRaises(HTTPException) as error:
                await self.start()
            self.assertEqual(error.exception.status_code, 403)
            zap.assert_not_awaited()

    async def test_scanner_outage_does_not_create_a_completed_or_dead_scan(self):
        with patch("app.scanner.zap_call", side_effect=RuntimeError("Unavailable")):
            with self.assertRaises(HTTPException) as error:
                await self.start()
        self.assertEqual(error.exception.status_code, 503)
        self.assertEqual(self.db.scalars(select(Scan)).all(), [])

    async def test_second_scan_cannot_reset_existing_session(self):
        with patch("app.scanner.zap_call", side_effect=self.zap):
            await self.start()
            with self.assertRaises(HTTPException) as error:
                await self.start()
        self.assertEqual(error.exception.status_code, 409)

    async def test_running_scan_cannot_be_deleted_or_marked_review_complete(self):
        with patch("app.scanner.zap_call", side_effect=self.zap):
            result, _ = await self.start()
        for operation in (main.delete_scan, main.complete_pentest):
            with self.assertRaises(HTTPException) as error:
                operation(result["scan_id"], self.request, self.db)
            self.assertEqual(error.exception.status_code, 409)

    async def test_passive_timeout_is_failed_not_clean_complete(self):
        async def pending(client, path, **params):
            return {"recordsToScan": "4"} if path.endswith("/recordsToScan/") else await self.zap(client, path, **params)
        with patch("app.scanner.zap_call", side_effect=pending), patch("app.scanner.PASSIVE_POLLS", 1):
            result, tasks = await self.start()
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "failed")
        self.assertIn("incomplete", scan.raw_output["detail"])
        self.assertLess(scan.raw_output["progress"], 100)

    async def test_cancelling_queued_run_prevents_network_execution(self):
        with patch("app.scanner.zap_call", side_effect=self.zap):
            result, tasks = await self.start()
            main.cancel_scan(result["scan_id"], self.request, self.db)
            self.calls.clear()
            await tasks()
        self.db.expire_all()
        self.assertEqual(self.db.get(Scan, result["scan_id"]).status, "cancelled")
        self.assertEqual(self.calls, [])

    async def test_only_scan_owner_can_cancel(self):
        with patch("app.scanner.zap_call", side_effect=self.zap):
            result, _ = await self.start()
        with patch("app.main.request_identity", return_value={"email": "other@example.test", "surname": "Other"}):
            with self.assertRaises(HTTPException) as error:
                main.cancel_scan(result["scan_id"], self.request, self.db)
        self.assertEqual(error.exception.status_code, 403)

    async def test_zap_json_error_with_http_200_is_not_success(self):
        import httpx
        transport = httpx.MockTransport(lambda request: httpx.Response(200, json={"code": "bad_api_key", "message": "Denied"}))
        async with httpx.AsyncClient(transport=transport) as client:
            with self.assertRaises(RuntimeError):
                await scanner.zap_call(client, "/JSON/core/view/version/")

    def test_legacy_scanner_url_alias_is_supported(self):
        with patch.dict(os.environ, {"ZAP_BASE_URL": "", "ZAP_API_URL": "http://legacy:8080"}):
            self.assertEqual(scanner.scanner_base_url(), "http://legacy:8080")

    async def test_four_tools_use_sql_only_policy_and_save_independent_tool_counts(self):
        async def four_tool_zap(client, path, **params):
            if path == "/JSON/ascan/view/scanners/":
                return {"scanners": [{"id": "40018", "name": "SQL Injection"}]}
            response = await self.zap(client, path, **params)
            if path.endswith("/alerts/"):
                response["alerts"].append({"alert": "SQL Injection", "url": self.target.url + "?id=1", "risk": "High", "pluginId": "40018", "param": "id"})
            return response
        config = main.ScanRequest(nmap_scan=True, active_scan=True, active_scan_authorized=True)
        network = {"ports": [{"port": 443, "state": "open"}], "ports_requested": [80,443], "alerts": [{"alert": "Open TCP port 443", "url": self.target.url, "risk": "Informational", "pluginId": "nmap-443"}]}
        tasks = BackgroundTasks()
        with patch.dict(os.environ, {"ENABLE_ACTIVE_SCANS": "true"}), patch("shutil.which", return_value="nmap"), patch("app.network_scan.scan_web_ports", new=AsyncMock(return_value=network)), patch("app.scanner.zap_call", side_effect=four_tool_zap):
            result = await main.start_passive_scan(self.target.id, config, self.request, tasks, self.db)
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete", scan.raw_output)
        tools = scan.raw_output["tool_results"]
        self.assertEqual(set(tools), {"crawler", "nmap", "zap", "sqli", "dir_bruter", "ai"})
        self.assertTrue(all(tools[key]["status"] == "complete" for key in ("crawler", "nmap", "zap", "sqli")))
        self.assertEqual(tools["ai"]["status"], "unavailable")
        self.assertEqual(tools["sqli"]["findings"], 1)
        self.assertEqual(tools["nmap"]["findings"], 1)
        enabled = [params["ids"] for path,params in self.calls if path == "/JSON/ascan/action/enableScanners/"]
        self.assertEqual(enabled, ["40018"])

    async def test_directory_discovery_is_saved_with_scoped_results_and_tool_counts(self):
        alert = {"alert": "Path discovered: /app/admin/ [403]", "name": "Directory discovery",
                 "url": self.target.url + "/admin/", "risk": "Informational", "pluginId": "dir-discovery"}
        tasks = BackgroundTasks()
        with patch("app.scanner.zap_call", side_effect=self.zap), patch("app.directory_scan.discover_directories", new=AsyncMock(return_value={"alerts": [alert], "requests": 34})):
            result = await main.start_passive_scan(self.target.id, main.ScanRequest(directory_scan=True), self.request, tasks, self.db)
            await tasks()
        self.db.expire_all()
        scan = self.db.get(Scan, result["scan_id"])
        self.assertEqual(scan.status, "complete")
        self.assertTrue(scan.configuration["directory_scan"])
        self.assertEqual(scan.raw_output["tool_results"]["dir_bruter"]["findings"], 1)
        self.assertIn(alert["url"], scan.raw_output["discovered_endpoints"])
        findings = self.db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
        directory = next(row for row in findings if row.category == "Directory discovery")
        self.assertEqual(directory.scanner_severity, "informational")
        self.assertEqual(directory.verification, "needs_review")

    async def test_active_checks_require_additional_authorization(self):
        with self.assertRaises(HTTPException) as error:
            await main.start_passive_scan(self.target.id, main.ScanRequest(active_scan=True), self.request, BackgroundTasks(), self.db)
        self.assertEqual(error.exception.status_code, 400)

    async def test_report_upgrade_request_keeps_saved_confidence(self):
        scan=Scan(id=str(uuid.uuid4()),target_id=self.target.id,status="complete",source="test",configuration={},raw_output={"ai_report":{"status":"complete","schema_version":3},"ai_confidence":{"status":"complete","estimates":{"saved":{"percent":71}}}})
        self.db.add(scan);self.db.commit()
        await main.create_scan_ai_report(scan.id,self.request,BackgroundTasks(),self.db)
        self.assertEqual(scan.raw_output["ai_confidence"]["estimates"]["saved"]["percent"],71)
