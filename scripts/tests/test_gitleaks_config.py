"""Exercise the narrow public-identifier exception with the pinned scanner.

Set GITLEAKS_BIN to the installed binary to run these integration checks.
Ordinary offline Python test runs explicitly skip them when it is absent.
Fixtures are assembled at runtime so no token-like test credentials enter Git.
"""

import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
CONFIG = ROOT / ".github/gitleaks.toml"
GITLEAKS = os.environ.get("GITLEAKS_BIN")
MERGE_PATH = "IoT-NTA-Edge/src/merge.py"


@unittest.skipUnless(GITLEAKS, "set GITLEAKS_BIN to run secret-scanner regression tests")
class GitleaksConfigTests(unittest.TestCase):
    def scan(self, path, content):
        with tempfile.TemporaryDirectory(prefix="nta-gitleaks-test-") as directory:
            root = Path(directory)
            scan_root = root / "scan"
            destination = scan_root / path
            destination.parent.mkdir(parents=True)
            destination.write_text(content, encoding="utf-8")
            report = root / "report.json"
            result = subprocess.run(
                [GITLEAKS, "dir", ".", "--config", str(CONFIG),
                 "--ignore-gitleaks-allow", "--redact=100", "--no-banner", "--no-color",
                 "--report-format", "json", "--report-path", str(report)],
                cwd=scan_root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, check=False, timeout=30,
            )
            self.assertIn(result.returncode, (0, 1), result.stderr)
            self.assertTrue(report.is_file(), result.stderr)
            findings = json.loads(report.read_text(encoding="utf-8"))
            return result.returncode, findings

    @staticmethod
    def public_import():
        identifier = "Gemma4" + "ForConditionalGeneration"
        return "from transformers import AutoTokenizer, " + identifier + "\n"

    @staticmethod
    def generic_fixture():
        value = base64.b64encode(bytes(range(32))).decode("ascii")
        return "api_key = " + repr(value)

    def assert_detection(self, result, expected_rule):
        returncode, findings = result
        self.assertEqual(returncode, 1)
        self.assertIn(expected_rule, {finding["RuleID"] for finding in findings})
        self.assertTrue(all(finding["Secret"] == "REDACTED" for finding in findings))

    def test_public_class_import_at_exact_allowed_path_passes(self):
        self.assertEqual(self.scan(MERGE_PATH, self.public_import()), (0, []))

    def test_real_generic_key_at_allowed_path_is_not_suppressed(self):
        self.assert_detection(self.scan(MERGE_PATH, self.generic_fixture() + "\n"), "generic-api-key")

    def test_same_public_import_at_another_path_is_not_suppressed(self):
        self.assert_detection(self.scan("other/merge.py", self.public_import()), "generic-api-key")

    def test_inline_allow_comment_does_not_suppress_a_token(self):
        suffix = hashlib.sha256(b"CI regression fixture, never a credential").hexdigest()[:36]
        value = "ghp_" + suffix
        content = "token = " + repr(value) + "  # gitleaks:allow\n"
        self.assert_detection(self.scan(MERGE_PATH, content), "github-pat")


if __name__ == "__main__":
    unittest.main()
