import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from fastapi import HTTPException, Request
from reportlab import rl_config
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base
from app.main import (
    ApiVerificationRequest, FindingLifecycleRequest, FindingSeverityRequest, VerificationRequest,
    assessment_report, assessment_report_pdf, delete_scan, list_scans, override_finding_severity, update_finding_lifecycle,
    verify_finding, verify_finding_api, workspace_snapshot,
)
from app.models import Finding, Scan, Target
from app.report_pdf import render_assessment_pdf


class WorkspaceSnapshotTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite://")
        self.addCleanup(engine.dispose)
        Base.metadata.create_all(engine)
        self.sessions = sessionmaker(bind=engine)
        self.request = Request({"type": "http", "headers": []})
        self.enterContext(patch("app.main.request_identity", return_value={
            "email": "owner@example.test", "surname": "Owner",
        }))
        with self.sessions.begin() as db:
            db.add(Target(id="site", name="Sample project", url="https://example.test/",
                          owner_contact="Owner", in_scope=["https://example.test/"], out_of_scope=[]))
            db.add(Scan(id="report", target_id="site", configuration={}, raw_output={},
                        uploaded_by_email="owner@example.test", uploaded_by_surname="Owner"))

    def add_finding(self):
        with self.sessions.begin() as db:
            db.add(Finding(id="row", scan_id="report", title="Example observation", category="Example",
                           url="https://example.test/", scanner_severity="low", risk_level="Low",
                           scanner_observation={}, classification={},
                           ai_review_sections={"check": {"summary": "Latest section text"}}))

    def assert_synced(self):
        # Use separate request sessions so the test catches discrepancies in persisted values.
        with self.sessions() as db:
            snapshot = workspace_snapshot(db=db)
        scan = next(item for item in snapshot["scans"] if item["id"] == "report")
        rows = [item for item in snapshot["findings"] if item["scan_id"] == scan["id"]]
        with self.sessions() as db:
            self.assertEqual(scan, next(item for item in list_scans(db=db) if item["id"] == "report"))
        before = datetime.now(timezone.utc)
        with self.sessions() as db, patch.object(rl_config, "pageCompression", 0), \
             patch("app.report_pdf.render_assessment_pdf", wraps=render_assessment_pdf) as render:
            response = assessment_report_pdf("report", db)
        self.assertTrue(response.body.startswith(b"%PDF-"))
        self.assertEqual(response.media_type, "application/pdf")
        self.assertIn("no-store", response.headers["cache-control"])
        self.assertIn("assessment-report.pdf", response.headers["content-disposition"])
        metadata, target, pdf_rows, pdf_summary = render.call_args.args
        self.assertEqual(target["name"], "Sample project")
        self.assertEqual(metadata["id"], scan["id"])
        generated = datetime.fromisoformat(pdf_summary["generated_at"])
        self.assertLessEqual(before, generated)
        self.assertLessEqual(generated, datetime.now(timezone.utc))
        self.assertEqual(pdf_summary, {**scan["summary"], "generated_at": pdf_summary["generated_at"]})
        self.assertEqual(scan["findings_count"], len(rows))
        self.assertEqual(scan["severity_counts"], pdf_summary["severity_counts"])
        self.assertEqual(response.headers["x-assessment-id"], scan["id"])
        self.assertEqual(response.headers["x-report-generated-at"], pdf_summary["generated_at"])
        with self.sessions() as db, patch("app.report_html.render_assessment_html", return_value="<html>snapshot</html>") as html:
            html_response = assessment_report("report", db)
        self.assertEqual(html.call_args.args[3]["verification_counts"], pdf_summary["verification_counts"])
        self.assertEqual(html.call_args.args[2], pdf_rows)
        self.assertEqual(html_response.headers["x-assessment-id"], scan["id"])
        self.assertEqual(html_response.headers["pragma"], "no-cache")

        self.assertEqual(sum(pdf_summary["severity_counts"].values()), len(rows))
        self.assertEqual(sum(pdf_summary["verification_counts"].values()), len(rows))
        self.assertCountEqual([row["id"] for row in pdf_rows], [row["id"] for row in rows])
        return scan["summary"], rows, response.body

    def test_split_review_and_manual_risk_survive_both_decision_endpoints(self):
        self.add_finding()
        summary, rows, _ = self.assert_synced()
        self.assertEqual(summary["ai_reviewed"], 1)
        self.assertTrue(rows[0]["ai_reviewed"])
        self.assertEqual(summary["severity_counts"]["low"], 1)
        self.assertEqual(summary["high_risk"], 0)
        with self.sessions() as db:
            override_finding_severity("row", FindingSeverityRequest(severity="Critical"), self.request, db)
            verify_finding_api("row", ApiVerificationRequest(action="Confirm"), self.request, db)
        summary, rows, pdf = self.assert_synced()
        self.assertEqual(summary["high_risk"], 1)
        self.assertEqual(rows[0]["effective_severity"], "critical")
        self.assertEqual(summary["severity_counts"]["low"], 0)
        self.assertIn(b"Latest section text", pdf)
        with self.sessions() as db:
            verify_finding("row", VerificationRequest(verification="confirmed", comment="New note"), self.request, db)
        summary, rows, pdf = self.assert_synced()
        self.assertEqual(rows[0]["scanner_severity"], "low")
        self.assertEqual(summary["severity_counts"]["critical"], 1)
        self.assertIn(b"New note", pdf)
        self.assertIn(b"Critical", pdf)

    def test_passed_retest_only_counts_as_solved_while_confirmed(self):
        self.add_finding()
        with self.sessions() as db:
            verify_finding("row", VerificationRequest(verification="confirmed"), self.request, db)
            update_finding_lifecycle("row", FindingLifecycleRequest(action="fix_implemented"), self.request, db)
            update_finding_lifecycle("row", FindingLifecycleRequest(action="retested", passed=True), self.request, db)
        summary, rows, pdf = self.assert_synced()
        self.assertEqual(summary["solved"], 1)
        self.assertTrue(rows[0]["is_solved"])
        self.assertIn(b"Retest passed", pdf)
        for decision, status in [("rejected", "Completed"), ("needs_review", "Needs Review")]:
            with self.subTest(decision=decision), self.sessions() as db:
                verify_finding("row", VerificationRequest(verification=decision), self.request, db)
                summary, rows, pdf = self.assert_synced()
                self.assertEqual(summary["solved"], 0)
                self.assertEqual(summary["assessment_status"], status)
                self.assertEqual(summary["verification_counts"][decision], 1)
                self.assertFalse(rows[0]["is_solved"])
                self.assertNotIn(b"Latest section text", pdf)

    def test_empty_then_populated_then_deleted_report(self):
        summary, rows, pdf = self.assert_synced()
        self.assertEqual(summary["total"], 0)
        self.assertEqual(rows, [])
        self.assertIn(b"No findings were recorded", pdf)
        self.add_finding()
        self.assertEqual(self.assert_synced()[0]["total"], 1)
        with self.sessions() as db:
            delete_scan("report", self.request, db)
        with self.sessions() as db:
            snapshot = workspace_snapshot(db=db)
            self.assertEqual(snapshot["scans"], [])
            self.assertEqual(snapshot["findings"], [])
            with self.assertRaises(HTTPException) as missing:
                assessment_report_pdf("report", db)
            self.assertEqual(missing.exception.status_code, 404)

    def test_reconfirming_requires_new_retest(self):
        self.add_finding()
        with self.sessions() as db:
            verify_finding("row", VerificationRequest(verification="confirmed"), self.request, db)
            update_finding_lifecycle("row", FindingLifecycleRequest(action="fix_implemented"), self.request, db)
            update_finding_lifecycle("row", FindingLifecycleRequest(action="retested", passed=True), self.request, db)
            verify_finding("row", VerificationRequest(verification="needs_review"), self.request, db)
            verify_finding("row", VerificationRequest(verification="confirmed"), self.request, db)
        summary, rows, _ = self.assert_synced()
        self.assertEqual(summary["validated_count"], 1)
        self.assertEqual(summary["solved"], 0)

    def test_exports_keep_two_runs_of_same_target_separate(self):
        self.add_finding()
        with self.sessions.begin() as db:
            db.add(Scan(id="second", target_id="site", configuration={}, raw_output={}))
            db.flush()
            db.add(Finding(id="other", scan_id="second", title="Other run", category="Example",url="https://example.test/",scanner_severity="low",risk_level="Low",scanner_observation={},classification={}))
        with self.sessions() as db:
            verify_finding("row", VerificationRequest(verification="confirmed", comment="Checked original run"), self.request, db)
        self.assertEqual(self.assert_synced()[0]["validated_count"], 1)
        with self.sessions() as db, patch("app.report_pdf.render_assessment_pdf", wraps=render_assessment_pdf) as render:
            assessment_report_pdf("second", db)
        self.assertEqual(render.call_args.args[3]["verification_counts"], {"needs_review":1,"confirmed":0,"rejected":0})
        self.assertEqual([row["id"] for row in render.call_args.args[2]], ["other"])
        with self.sessions() as db:
            verify_finding("row", VerificationRequest(verification="rejected", comment="Rechecked evidence"), self.request, db)
        summary, rows, _ = self.assert_synced()
        self.assertEqual(summary["verification_counts"], {"needs_review":0,"confirmed":0,"rejected":1})
        self.assertEqual(rows[0]["assessor_comment"], "Rechecked evidence")
