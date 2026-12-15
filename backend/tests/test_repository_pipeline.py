import re
import unittest
from unittest.mock import patch

import httpx

from app.main import GROQ_ESTIMATED_CHARS_PER_TOKEN, GROQ_MAX_INPUT_CHARS, build_groq_request_messages, groq_remediation_schema, repository_context_for_ui, validate_groq_remediation
from app.target_repository import target_url_matches, _route_from_page, _route_matches, _resolve_import


class RepositoryBindingTests(unittest.TestCase):
    def test_matching_host_and_path_are_bound_to_contnental(self):
        target = {"url": "https://contnental-fitness-gym-iota.vercel.app/", "in_scope": ["https://contnental-fitness-gym-iota.vercel.app/"], "out_of_scope": []}
        self.assertEqual(target_url_matches("https://CONTNENTAL-FITNESS-GYM-IOTA.VERCEL.APP/register#x", target), (True, "Matched"))

    def test_unapproved_domain_and_explicit_out_of_scope_are_unverified(self):
        target = {"url": "https://contnental-fitness-gym-iota.vercel.app/", "in_scope": ["https://contnental-fitness-gym-iota.vercel.app/"],
                  "out_of_scope": ["https://contnental-fitness-gym-iota.vercel.app/admin"]}
        self.assertFalse(target_url_matches("https://example.com/register", target)[0])
        self.assertEqual(target_url_matches("https://contnental-fitness-gym-iota.vercel.app/admin/settings", target)[1], "UNVERIFIED repository")

    def test_context_route_selection_and_import_resolution(self):
        self.assertEqual(_route_from_page("app/(auth)/register/page.tsx"), "/register")
        self.assertTrue(_route_matches("/users/[id]", "/users/42"))
        paths = {"app/(auth)/register/actions.ts"}
        self.assertEqual(_resolve_import("./actions", "app/(auth)/register/page.tsx", paths), "app/(auth)/register/actions.ts")

    def test_repository_context_access_failure_is_unverified(self):
        with patch("app.target_repository.httpx.AsyncClient", side_effect=httpx.ConnectError("offline")):
            import asyncio
            from app.target_repository import build_repository_context
            result = asyncio.run(build_repository_context("https://contnental-fitness-gym-iota.vercel.app/register"))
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

    def test_serialized_groq_request_stays_within_budget_and_keeps_only_relevant_sources(self):
        zap = {
            "alert_rule_name": "Missing Anti-clickjacking Header", "risk": "Medium", "confidence": "Medium",
            "affected_url_endpoint": "https://contnental-fitness-gym-iota.vercel.app/register", "method": "GET",
            "parameter": "", "evidence": "", "zap_original_solution": "Use frame protection.", "cwe": "CWE-1021",
            "description": "Missing clickjacking response protection.",
        }
        route_files = {f"app/register/part-{index}.tsx": (f"{line}: export const source{index} = true;\n" for line in range(1, 801)) for index in range(5)}
        route_files = {path: "".join(lines) for path, lines in route_files.items()}
        target_context = {
            "repository_identity": "Cevastien/contnental-gym", "branch": "main", "source_commit": "a" * 40,
            "repository_status": "Matched", "context_status": "MATCHED", "route": "/register",
            "matching_source_files": route_files,
            "config_deployment_files": {"vercel.json": "".join(f"{line}: {{\"headers\":[]}}\n" for line in range(1, 301))},
            "middleware_and_header_files": {"middleware.ts": "export function middleware() {}\n" * 300},
            "context_files": {**route_files, "vercel.json": "".join(f"{line}: {{\"headers\":[]}}\n" for line in range(1, 301))},
            "live_response": {"status": "available", "url": zap["affected_url_endpoint"], "status_code": 200,
                              "headers": {"x-frame-options": "DENY", "content-security-policy": "frame-ancestors 'none'",
                                          "set-cookie": "private=do-not-send", "server": "not-needed"}},
        }
        messages = build_groq_request_messages("Ground only the provided evidence.", zap, target_context)
        serialized = __import__("json").dumps({"messages": messages}, ensure_ascii=False, separators=(",", ":"))
        user = __import__("json").loads(messages[1]["content"])
        sources = user["TARGET CONTEXT"]["source_files"]
        ui_sources = repository_context_for_ui(target_context, zap)["files"]
        matching = [item["path"] for item in sources if item["path"].startswith("app/register/")]
        self.assertLessEqual(len(serialized), GROQ_MAX_INPUT_CHARS)
        estimate = int((len(serialized) + GROQ_ESTIMATED_CHARS_PER_TOKEN - 1) / GROQ_ESTIMATED_CHARS_PER_TOKEN)
        self.assertLessEqual(estimate + 1_600, 7_600)
        self.assertEqual(len(matching), 5)
        self.assertEqual(len(sources), 6)
        self.assertTrue(all(item["excerpt"] and re.search(r"\d+:", item["excerpt"]) for item in sources))
        self.assertEqual([item["path"] for item in sources], [item["path"] for item in ui_sources])
        self.assertEqual([item["excerpt"] for item in sources], [item["snippet"] for item in ui_sources])
        self.assertIn("live_response", user["TARGET CONTEXT"])
        self.assertNotIn("set-cookie", serialized.lower())
        self.assertNotIn("do-not-send", serialized)
        self.assertEqual(user["ZAP FINDING JSON"]["alert_rule_name"], zap["alert_rule_name"])


if __name__ == "__main__":
    unittest.main()
