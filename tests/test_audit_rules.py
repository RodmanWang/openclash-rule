import tempfile
import unittest
from pathlib import Path

from scripts import audit_rules


class RuleAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = Path(self.tmp.name) / "provider.yaml"

    def tearDown(self):
        self.tmp.cleanup()

    def audit(self, text):
        self.path.write_text(text, encoding="utf-8")
        return audit_rules.audit_file(self.path)

    def test_flags_fullwidth_comma_and_dash(self):
        issues = self.audit(
            "payload:\n"
            "  - DOMAIN-SUFFIX，example.com\n"
            "  - DOMAIN－SUFFIX,example.org\n"
        )
        messages = [issue["message"] for issue in issues]
        self.assertTrue(any("non-ASCII punctuation" in message for message in messages))

    def test_suggests_typo_in_rule_type(self):
        issues = self.audit("payload:\n  - DOMIAN-SUFFIX,example.com\n")
        self.assertTrue(any("possible rule-type typo: DOMAIN-SUFFIX" in x["message"] for x in issues))

    def test_flags_malformed_domain_and_cidr(self):
        issues = self.audit(
            "payload:\n"
            "  - DOMAIN-SUFFIX,example..com\n"
            "  - IP-CIDR,999.1.1.0/24\n"
        )
        self.assertTrue(any("malformed domain" in x["message"] for x in issues))
        self.assertTrue(any("invalid IP-CIDR" in x["message"] for x in issues))

    def test_accepts_ascii_rules_and_bare_ip_networks(self):
        issues = self.audit(
            "payload:\n"
            "  - DOMAIN-SUFFIX,example.com\n"
            "  - IP-CIDR,192.0.2.0/24,no-resolve\n"
            "  - '2001:db8::/32'\n"
        )
        self.assertEqual(issues, [])

    def test_empty_provider_is_valid(self):
        self.assertEqual(self.audit("payload:\n"), [])


if __name__ == "__main__":
    unittest.main()

    def test_flags_missing_comma_after_rule_type(self):
        issues = self.audit("payload:\\n  - DOMAIN-SUFFIX example.com\\n")
        self.assertTrue(any("missing the required ASCII comma" in x["message"] for x in issues))

    def test_flags_missing_yaml_list_marker(self):
        issues = self.audit("payload:\\n  DOMAIN-SUFFIX,example.com\\n")
        self.assertTrue(any("missing YAML list marker '-'" in x["message"] for x in issues))

    def test_flags_ascii_semicolon_and_keyword_trailing_slashes(self):
        issues = self.audit(
            "payload:\\n"
            "  - DOMAIN-KEYWORD,aliapp/\\n"
            "  - DOMAIN-KEYWORD,aliapp\\\\\\n"
            "  - DOMAIN-KEYWORD,aliapp;\\n"
        )
        messages = [x["message"] for x in issues]
        self.assertTrue(any("trailing slash or backslash" in x for x in messages))
        self.assertTrue(any("non-ASCII punctuation" in x for x in messages))

    def test_accepts_cidr_slash_and_regex_escape(self):
        issues = self.audit(
            "payload:\\n"
            "  - IP-CIDR,192.0.2.0/24,no-resolve\\n"
            "  - DOMAIN-REGEX,example\\\\.com\\n"
        )
        self.assertEqual(issues, [])
