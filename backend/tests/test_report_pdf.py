import unittest
from unittest.mock import patch

from reportlab import rl_config

from app.report_pdf import render_assessment_pdf


class AssessmentPdfTests(unittest.TestCase):
    def render(self, rows, summary, target=None):
        scan = {"id": "assessment-example", "status": "complete", "created_at": "2026-11-01T11:00:00Z",
                "method": "Imported sample report.", "limitations": "Review is still required."}
        # Leave the test document streams readable without another PDF library.
        with patch.object(rl_config, "pageCompression", 0):
            data = render_assessment_pdf(scan, target, rows, summary)
        self.assertTrue(data.startswith(b"%PDF-"))
        return data

    def test_empty_assessment_with_missing_target(self):
        pdf = self.render([], {"total": 0, "assessment_status": "Processing"})
        self.assertIn(b"Processing", pdf)
        self.assertIn(b"No findings were recorded", pdf)
        self.assertIn(b"Not recorded", pdf)
        self.assertNotIn(b"NoneType", pdf)

    def test_current_risk_decisions_notes_and_sanitized_review(self):
        findings = [
            {"title": "A & B", "effective_severity": "critical", "scanner_severity": "low",
             "verification": "confirmed", "retest_status": "passed", "is_solved": True,
             "assessor_comment": "Updated assessor note", "retest_notes": "Recheck completed",
             "ai_review_sections": {"fix": {"summary": "Latest suggestion", "steps": ["Compare values."]}},
             "ai_analysis": {"result": {"remediation": "Stale suggestion"}}},
            {"title": "Pending", "verification": "needs_review", "assessor_comment": "Awaiting feedback",
             "evidence": "Unconfirmed evidence"},
            {"title": "Other", "verification": "rejected", "assessor_comment": "Reviewed manually",
             "description": "Rejected description"},
        ]
        summary = {"total": 3, "verification_counts": {"confirmed": 1, "rejected": 1, "needs_review": 1},
                   "severity_counts": {"critical": 1, "unknown": 2}, "solved": 1, "high_risk": 1,
                   "ai_reviewed": 1, "assessment_status": "Needs Review", "generated_at": "2026-11-02T13:15:16+02:00"}
        pdf = self.render(findings, summary, {"name": "Example <img src='missing'>", "in_scope": None})
        for text in ("Needs Review", "Critical", "Low", "Verified fix", "Retest passed", "Recheck completed",
                     "Awaiting feedback", "To review", "False positive", "Reviewed manually", "Updated assessor note",
                     "Latest suggestion", "Compare values.", "A & B", "img src='missing'", "Imported sample report.",
                     "02 Nov 2026, 11:15:16 UTC"):
            self.assertIn(text.encode(), pdf, text)
        for omitted in (b"Stale suggestion", b"Rejected description", b"Unconfirmed evidence"):
            self.assertNotIn(omitted, pdf)

    def test_large_table_repeats_columns_and_preserves_oversized_values(self):
        findings = [{"title": f"Record {index}", "verification": "needs_review",
                     "url": "https://example.test/" + "a" * 80} for index in range(40)]
        findings[0]["assessor_comment"] = "word " * 1100 + "\nNOTE_END"
        findings[-1].update(verification="confirmed", description="X" * 7000 + "\nDESCRIPTION_END")
        pdf = self.render(findings, {"total": 40, "verification_counts": {"needs_review": 39, "confirmed": 1}})
        self.assertGreater(pdf.count(b"FINDING AND LOCATION"), 1)
        self.assertIn(b"Page 2", pdf)
        self.assertIn(b"NOTE_END", pdf)
        self.assertIn(b"DESCRIPTION_END", pdf)
        self.assertIn(b"Record 39", pdf)
        self.assertIn(b"Review is still required.", pdf)

    def test_ai_code_is_selectable_print_text(self):
        scan={"id":"code","ai_report":{"status":"complete","guidance":[{"title":"Header","code_examples":[{"label":"Inspect","code":"curl.exe -I 'https://example.test/'","where_to_use":"Local terminal","expected_result":"Check headers"}]}]}}
        with patch.object(rl_config,"pageCompression",0):
            pdf=render_assessment_pdf(scan,None,[],{})
        self.assertIn(b"curl.exe -I",pdf)
        self.assertIn(b"Suggested template; verify before use.",pdf)
