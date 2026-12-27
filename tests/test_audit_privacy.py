"""Unit tests for privacy-gdpr-guard offline scanner."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

SKILL_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = SKILL_ROOT / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import audit_privacy  # noqa: E402


RISKY_DIR = SKILL_ROOT / "assets" / "sample_risky_export"
COMPLIANT_DIR = SKILL_ROOT / "assets" / "sample_compliant_dir"

SYNTHETIC_PII_VALUES = [
    "4242 4242 4242 4242",
    "4242424242424242",
    "123-45-6789",
    "jordan.demo@acme-demo.org",
    "+1-555-019-2834",
    "203.0.113.42",
]


class TestAuditPrivacy(unittest.TestCase):
    def test_luhn_validation(self):
        self.assertTrue(audit_privacy.luhn_valid("4242424242424242"))
        self.assertTrue(audit_privacy.luhn_valid("4111111111111111"))
        self.assertFalse(audit_privacy.luhn_valid("4242424242424241"))
        self.assertFalse(audit_privacy.luhn_valid("0000000000000000"))
        self.assertFalse(audit_privacy.luhn_valid("12345"))

    def test_all_ten_rules_trigger_on_risky_fixture(self):
        report = audit_privacy.scan_target(str(RISKY_DIR))
        rule_ids = {f["rule_id"] for f in report["findings"]}
        expected = {f"PGG-{i:03d}" for i in range(1, 11)}
        self.assertEqual(expected, rule_ids)
        self.assertEqual(report["status"], "FAIL")
        self.assertLess(report["score"], 50)

    def test_strict_redaction_in_all_formats(self):
        report = audit_privacy.scan_target(str(RISKY_DIR))
        outputs = {
            "text": audit_privacy.render_text(report),
            "md": audit_privacy.render_md(report),
            "json": audit_privacy.render_json(report),
            "html": audit_privacy.render_html(report),
        }
        for fmt, body in outputs.items():
            with self.subTest(format=fmt):
                self.assertIn("[REDACTED]", body)
                for secret in SYNTHETIC_PII_VALUES:
                    self.assertNotIn(secret, body, f"Raw value leaked in {fmt} output")

    def test_compliant_dir_scores_100_with_zero_findings(self):
        report = audit_privacy.scan_target(str(COMPLIANT_DIR))
        self.assertEqual(report["score"], 100)
        self.assertEqual(report["total_findings"], 0)
        self.assertEqual(report["status"], "PASS")

    def test_cli_out_and_fail_on(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "report.json"
            exit_risky = audit_privacy.main(
                [str(RISKY_DIR), "--format", "json", "--out", str(out_file), "--fail-on", "high"]
            )
            self.assertEqual(exit_risky, 1)
            self.assertTrue(out_file.is_file())
            parsed = json.loads(out_file.read_text(encoding="utf-8"))
            self.assertEqual(parsed["tool"], "privacy-gdpr-guard")
            self.assertEqual(parsed["redaction_token"], "[REDACTED]")

            html_file = Path(tmp) / "report.html"
            exit_ok = audit_privacy.main(
                [str(COMPLIANT_DIR), "--format", "html", "--out", str(html_file), "--fail-on", "info"]
            )
            self.assertEqual(exit_ok, 0)
            html_text = html_file.read_text(encoding="utf-8")
            self.assertIn("100/100", html_text)
            self.assertIn("PASS -- No privacy or PII exposure risks detected.", html_text)

    def test_missing_target_returns_exit_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does_not_exist"
            code = audit_privacy.main([str(missing)])
            self.assertEqual(code, 2)


if __name__ == "__main__":
    unittest.main()
