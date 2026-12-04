import unittest
from baseline_audit import parse_config, compare_configs

class BaselineAuditTests(unittest.TestCase):
    def test_added_removed_changed(self):
        result = compare_configs("a=1\nb=2\nc=3", "a=9\nc=3\nd=4")
        self.assertEqual(result["added"][0]["key"], "d")
        self.assertEqual(result["removed"][0]["key"], "b")
        self.assertEqual(result["changed"][0]["key"], "a")

    def test_secret_values_redacted(self):
        result = compare_configs("api_key=old", "api_key=new")
        self.assertEqual(result["changed"][0]["baseline"], "[REDACTED]")
        self.assertEqual(result["changed"][0]["current"], "[REDACTED]")

    def test_malformed_line_rejected(self):
        with self.assertRaises(ValueError):
            parse_config("not-a-pair")

if __name__ == "__main__":
    unittest.main()
