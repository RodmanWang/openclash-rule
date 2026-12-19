import importlib.util
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "optimize_rules.py"
SPEC = importlib.util.spec_from_file_location("optimizer", SCRIPT)
optimizer = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(optimizer)


class OptimizerSafetyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text):
        path = self.root / name
        path.write_text(text, encoding="utf-8")
        return path

    def test_empty_payload_is_valid_and_unchanged(self):
        text = "payload:\n# > intentionally empty\n#- DOMAIN-SUFFIX,example.com\n"
        path = self.write("NoPass.yaml", text)
        plans = optimizer.optimize_all(self.root)
        self.assertEqual(plans[0]["status"], "skip-empty")
        self.assertEqual(path.read_text(encoding="utf-8"), text)

    def test_free_form_comments_are_never_detached(self):
        text = "payload:\n  # explanation for next rule\n  - DOMAIN-SUFFIX,example.com\n"
        path = self.write("commented.yaml", text)
        plans = optimizer.optimize_all(self.root)
        self.assertEqual(plans[0]["status"], "skipped-comments")
        self.assertEqual(path.read_text(encoding="utf-8"), text)

    def test_preflight_failure_writes_nothing(self):
        good = self.write("good.yaml", "payload:\n  - DOMAIN-SUFFIX,example.com\n")
        bad = self.write("bad.yaml", "payload: [broken\n")
        before = good.read_text(encoding="utf-8")
        with self.assertRaises(ValueError):
            optimizer.optimize_all(self.root)
        self.assertEqual(good.read_text(encoding="utf-8"), before)
        self.assertEqual(bad.read_text(encoding="utf-8"), "payload: [broken\n")


    def test_categories_and_rule_ownership_are_preserved(self):
        text = (
            "payload:\\n"
            "# > Zulu\\n"
            "  - DOMAIN-SUFFIX,google.com\\n"
            "  - DOMAIN-SUFFIX,google.com\\n"
            "# > Alpha\\n"
            "  - DOMAIN-SUFFIX,microsoft.com\\n"
            "  - DOMAIN-SUFFIX,google.com\\n"
        )
        path = self.write("categories.yaml", text)
        plans = optimizer.optimize_all(self.root)
        self.assertEqual(plans[0]["status"], "updated")
        self.assertEqual(plans[0]["duplicates"], 1)
        result = path.read_text(encoding="utf-8")
        self.assertLess(result.index("# > Zulu"), result.index("# > Alpha"))
        self.assertEqual(
            result.count("  - DOMAIN-SUFFIX,google.com"),
            2,
            "same rule in different existing categories must remain in both",
        )
        self.assertIn("# > Zulu\\n  - DOMAIN-SUFFIX,google.com\\n# > Alpha", result)
        self.assertIn(
            "# > Alpha\\n  - DOMAIN-SUFFIX,microsoft.com\\n  - DOMAIN-SUFFIX,google.com",
            result,
        )

    def test_duplicate_removal_is_file_local_and_semantics_checked(self):
        self.write("one.yaml", "payload:\n  - DOMAIN-SUFFIX,example.com\n  - DOMAIN-SUFFIX,example.com\n")
        self.write("two.yaml", "payload:\n  - DOMAIN-SUFFIX,example.com\n")
        plans = optimizer.optimize_all(self.root)
        by_name = {Path(p["path"]).name: p for p in plans}
        self.assertEqual(by_name["one.yaml"]["duplicates"], 1)
        self.assertEqual(by_name["two.yaml"]["duplicates"], 0)


if __name__ == "__main__":
    unittest.main()
