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
        def from_schema(schema):
            if "enum" in schema:
                return schema["enum"][0]
            if schema["type"] == "string":
                return "Finding-specific response from Groq."
            if schema["type"] == "integer":
                return 15
            if schema["type"] == "boolean":
                return False
            if schema["type"] == "array":
                return []
            if schema["type"] == "object":
                return {key: from_schema(value) for key, value in schema["properties"].items()}
            raise AssertionError(schema)
        response = from_schema(groq_remediation_schema())
        response["explanation"] = "The scanner evidence and route context indicate a missing anti-framing policy."
        response["primary_recommendation"]["summary"] = "Add the policy in the confirmed response configuration."
        response["human_difficulty"] = "Easy"
        return response

    def test_output_schema_requires_structured_finding_fields(self):
        schema = groq_remediation_schema()
        self.assertIn("root_cause", schema["required"])
        self.assertIn("primary_recommendation", schema["required"])
        self.assertIn("alternatives", schema["required"])

    def test_incomplete_groq_json_is_rejected(self):
        with self.assertRaises(ValueError):
            validate_groq_remediation({"explanation": "A dynamic explanation from Groq."})

    def test_complete_finding_specific_response_is_preserved(self):
        response = self.valid_response()
        self.assertEqual(validate_groq_remediation(response)["explanation"], response["explanation"])

    def test_unexpected_model_fields_are_rejected(self):
        response = self.valid_response()
        response["template_text"] = "generic answer"
        with self.assertRaises(ValueError):
            validate_groq_remediation(response)


if __name__ == "__main__":
    unittest.main()
