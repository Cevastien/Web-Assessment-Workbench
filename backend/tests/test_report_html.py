import unittest
from app.report_html import render_assessment_html

class HtmlReportTests(unittest.TestCase):
    def test_branded_print_report_is_scoped_escaped_and_unsigned(self):
        rows=[{"title":"<script>alert(1)</script>","url":"https://example.test/<img>","effective_severity":"medium","verification":"needs_review"}]
        scan={"id":"scan-one","status":"complete","uploaded_by_surname":"Owner & reviewer","created_at":"2026-12-01T10:00:00Z","limitations":"Scoped snapshot"}
        report=render_assessment_html(scan,{"name":"Example","url":"https://example.test","in_scope":["https://example.test/"],"out_of_scope":[]},rows,{"severity_counts":{"medium":1},"verification_counts":{"needs_review":1}})
        for required in ("PENTEST WORKBENCH","@page{size:A4","Review &amp; sign-off","Signature:","scan-one","To review","Owner &amp; reviewer","fill-rule=\"evenodd\"","Print / Save as PDF"):
            self.assertIn(required,report)
        self.assertIn("&lt;script&gt;",report)
        self.assertNotIn("<script>",report)
        self.assertNotIn("<img>",report)
        self.assertIn("unsigned until signed manually",report)
    def test_empty_report_has_no_invented_confirmation(self):
        report=render_assessment_html({"id":"empty"},None,[],{})
        self.assertIn("No findings recorded",report)
        self.assertIn("No findings have been confirmed",report)

    def test_ai_code_is_printable_and_escaped(self):
        scan={"id":"code","ai_report":{"status":"complete","guidance":[{"title":"Header","code_examples":[{"label":"Inspect","code":"<script>example</script>","where_to_use":"Local terminal","expected_result":"Check headers"}]}]}}
        report=render_assessment_html(scan,None,[],{})
        self.assertIn("&lt;script&gt;example&lt;/script&gt;",report)
        self.assertIn("Suggested template; verify before use.",report)
        self.assertNotIn("<script>example",report)
