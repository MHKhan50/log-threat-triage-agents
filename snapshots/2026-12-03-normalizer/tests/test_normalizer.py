import unittest
from normalizer import parse_line, build_timeline

class NormalizerTests(unittest.TestCase):
    def test_valid_line(self):
        item = parse_line("timestamp=2026-12-03T09:12:00Z source=auth event=login status=failed")
        self.assertEqual(item["source"], "auth")
        self.assertEqual(item["status"], "failed")

    def test_invalid_line_preserved_as_error(self):
        item = parse_line("source=auth event=login")
        self.assertIn("parse_error", item)
        self.assertIn("raw", item)

    def test_timeline_sorted(self):
        text = ("timestamp=2026-12-03T09:14:00Z source=b event=backup\n"
                "timestamp=2026-12-03T09:12:00Z source=a event=login")
        result = build_timeline(text)
        self.assertEqual(result["events"][0]["source"], "a")

if __name__ == "__main__":
    unittest.main()
