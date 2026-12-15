import unittest

from app.main import normalize_repository_file_references, repository_path_aliases


class RepositoryFileGroundingTests(unittest.TestCase):
    def test_only_pinned_tree_files_and_unambiguous_extension_aliases_are_accepted(self):
        aliases = repository_path_aliases({"vercel.json", "app/admin/page.tsx"})

        normalized, unknown = normalize_repository_file_references(
            {"summary": "Check vercel.js and app/admin/page.TS", "file_path": "vercel.js"},
            aliases,
        )

        self.assertEqual(normalized["summary"], "Check vercel.json and app/admin/page.tsx")
        self.assertEqual(normalized["file_path"], "vercel.json")
        self.assertEqual(unknown, set())

    def test_nonexistent_repository_filename_is_removed_not_accepted(self):
        aliases = repository_path_aliases({"next.config.ts", "app/admin/page.tsx"})

        normalized, unknown = normalize_repository_file_references(
            {"summary": "Edit vercel.js", "code": "// vercel.js"}, aliases
        )

        self.assertEqual(normalized["summary"], "Edit [file not present in pinned repository]")
        self.assertEqual(normalized["code"], "// [file not present in pinned repository]")
        self.assertEqual(unknown, {"vercel.js"})


if __name__ == "__main__":
    unittest.main()
