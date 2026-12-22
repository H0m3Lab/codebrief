"""Tests for audit/leak_guard.py: python -m unittest discover -s tests"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("leak_guard", ROOT / "audit" / "leak_guard.py")
lg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lg)

FAKE = "Qz8fakeRefreshValue0123456789abcdefXYZ"   # guard:allow (fake test value)


class LeakGuard(unittest.TestCase):
    def creds(self, tmp):
        d = Path(tmp) / ".codex"
        d.mkdir()
        (d / "auth.json").write_text(json.dumps({"tokens": {"refresh_token": FAKE, "account_id": "short"}}))
        return [str(d)]

    def run_guard(self, tmp, text):
        rep = Path(tmp) / "report.md"
        rep.write_text(text)
        return lg.main(["x", str(rep)] + self.creds(tmp))

    def test_clean_report_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_guard(tmp, "## Findings\n| HIGH | app | a.py:3 | x | y | z |\n"), 0)

    def test_own_credential_value_is_withheld(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_guard(tmp, f"## Findings\nthe file said {FAKE} here\n"), 3)

    def test_token_shapes_are_withheld(self):
        for leak in ["sk-ant-oat01-" + "A" * 40, "ya29." + "b" * 40, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlX3Rlc3RfdmFsdWU",  # guard:allow
                     "ghp_" + "c" * 36, "-----BEGIN OPENSSH PRIVATE KEY-----"]:  # guard:allow (fake test values)
            with tempfile.TemporaryDirectory() as tmp:
                self.assertEqual(self.run_guard(tmp, f"## Findings\n{leak}\n"), 3, leak)

    def test_unreadable_login_file_withholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep, big = Path(tmp) / "report.md", Path(tmp) / "auth.json"
            rep.write_text("## Findings\n")
            big.write_text("x" * 2_000_001)
            self.assertEqual(lg.main(["x", str(rep), str(big)]), 3)
            self.assertEqual(lg.main(["x", str(rep), str(Path(tmp) / "not-there.json")]), 0)
            with mock.patch("builtins.open", side_effect=[open(rep), PermissionError()]):
                big.write_text("{}")
                self.assertEqual(lg.main(["x", str(rep), str(big)]), 3)

    def test_folder_that_cannot_be_listed_withholds(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep = Path(tmp) / "report.md"
            rep.write_text("## Findings\n")
            with mock.patch("os.scandir", side_effect=PermissionError(13, "no", str(tmp))):
                self.assertEqual(lg.main(["x", str(rep), str(tmp)]), 3)

    def test_short_values_and_paths_do_not_block(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_guard(tmp, "## Findings\naccount short, see /home/user/.codex\n"), 0)


if __name__ == "__main__":
    unittest.main()
