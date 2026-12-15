import unittest
from unittest.mock import patch

import httpx

from app.main import groq_remediation_schema, validate_groq_remediation
from app.target_repository import target_url_matches, _route_from_page, _route_matches, _resolve_import


class RepositoryBindingTests(unittest.TestCase):
    def test_matching_host_and_path_are_bound_to_contnental(self):
        target = {"url": "https://contnental-gym.vercel.app/", "in_scope": ["https://contnental-gym.vercel.app/"], "out_of_scope": []}
        self.assertEqual(target_url_matches("https://CONTNENTAL-GYM.VERCEL.APP/register#x", target), (True, "Matched"))

    def test_unapproved_domain_and_explicit_out_of_scope_are_unverified(self):
        target = {"url": "https://contnental-gym.vercel.app/", "in_scope": ["https://contnental-gym.vercel.app/"],
                  "out_of_scope": ["https://contnental-gym.vercel.app/admin"]}
        self.assertFalse(target_url_matches("https://example.com/register", target)[0])
        self.assertEqual(target_url_matches("https://contnental-gym.vercel.app/admin/settings", target)[1], "UNVERIFIED repository")

    def test_context_route_selection_and_import_resolution(self):
        self.assertEqual(_route_from_page("app/(auth)/register/page.tsx"), "/register")
        self.assertTrue(_route_matches("/users/[id]", "/users/42"))
        paths = {"app/(auth)/register/actions.ts"}
        self.assertEqual(_resolve_import("./actions", "app/(auth)/register/page.tsx", paths), "app/(auth)/register/actions.ts")

    def test_repository_context_access_failure_is_unverified(self):
        with patch("app.target_repository.httpx.AsyncClient", side_effect=httpx.ConnectError("offline")):
            import asyncio
            from app.target_repository import build_repository_context
            result = asyncio.run(build_repository_context("https://contnental-gym.vercel.app/register"))
        self.assertEqual(result["context_status"], "UNVERIFIED")
        self.assertFalse(result.get("matching_source_found", False))


class GroqSchemaTests(unittest.TestCase):
    @staticmethod
    def valid_response():
        return {
            "explanation": "Groq's finding-specific explanation.",
            "why_it_matters": "A visitor may receive a stale cached response.",
            "possible_impact": "A shared cache could retain public response content.",
            "evidence_assessment": "possible",
            "evidence_reasoning": "The report identifies a Cache-Control directive.",
            "suggested_severity": "Informational",
            "reasoning": "The imported alert is informational.",
            "fix_status": "NO_FIX",
            "exact_file_path": "",
            "copy_paste_code": "",
            "fix_instructions": [],
            "investigation_steps": ["Inspect the response policy."],
            "verification_step": "Check the response Cache-Control header.",
        }

    def test_output_schema_requires_structured_finding_fields(self):
        schema = groq_remediation_schema()
        self.assertIn("explanation", schema["required"])
        self.assertIn("fix_status", schema["required"])
        self.assertNotIn("root_cause", schema["required"])
        self.assertTrue(schema["additionalProperties"])

    def test_incomplete_groq_json_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_groq_remediation({"explanation": "A dynamic explanation from Groq."})

    def test_complete_finding_specific_response_is_preserved(self):
        response = self.valid_response()
        self.assertEqual(validate_groq_remediation(response)["explanation"], response["explanation"])

    def test_optional_fields_default_safely_and_extra_fields_are_ignored(self):
        response = self.valid_response()
        response["template_text"] = "extra model metadata"
        parsed = validate_groq_remediation(response)
        self.assertEqual(parsed["template_text"], "extra model metadata")
        self.assertEqual(parsed["root_cause"], {"summary": "", "evidence": []})
        self.assertEqual(parsed["alternatives"], [])


if __name__ == "__main__":
    unittest.main()
