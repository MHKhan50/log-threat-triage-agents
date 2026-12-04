import unittest
from sbom import build_inventory, normalize_name

class SBOMTests(unittest.TestCase):
    def test_normalization(self):
        self.assertEqual(normalize_name("My_Package.Name"), "my-package-name")

    def test_inventory_flags_unpinned_and_duplicates(self):
        result = build_inventory("requests\nRequests>=2.0\nflask==3.0")
        self.assertEqual(result["package_count"], 3)
        self.assertIn("requests", result["duplicates"])
        self.assertIn("requests", result["unversioned_or_unconstrained"])

    def test_comments_and_directives(self):
        result = build_inventory("# comment\n--index-url https://example.org\nclick>=8")
        self.assertEqual(result["package_count"], 1)
        self.assertEqual(len(result["notes"]), 1)

if __name__ == "__main__":
    unittest.main()
