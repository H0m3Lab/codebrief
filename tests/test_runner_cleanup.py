"""weekly-audit.sh makes its clones read-only. Before 2026-12-09 a plain rm -rf could not remove them, so a second run
on the same day audited the OLD clones (every git clone failed on the existing folder) and old work folders stayed.
These tests run the runner's own clear_dir() and fail on the old `rm -rf`."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent.parent / "audit" / "weekly-audit.sh"


def runner_clear_dir():
    m = re.search(r"^clear_dir\(\) \{.*?\}$", SCRIPT.read_text(), re.M)
    assert m, "weekly-audit.sh has no clear_dir()"
    return m.group(0)


def read_only_clone(root):
    repo = Path(root) / "repos" / "app"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("x = 1\n")
    subprocess.run(["chmod", "-R", "a-w", str(Path(root) / "repos")], check=True)   # what the runner does
    return repo


class ClearDir(unittest.TestCase):
    @unittest.skipIf(os.geteuid() == 0, "root ignores the read-only bits")
    def test_read_only_clones_are_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp) / "2026-12-09"
            read_only_clone(work)
            r = subprocess.run(["bash", "-c", runner_clear_dir() + '\nclear_dir "$1"', "x", str(work)])
            self.assertEqual(r.returncode, 0)
            self.assertFalse(work.exists(), "old clones left behind would be audited again")

    def test_missing_folder_is_fine(self):
        with tempfile.TemporaryDirectory() as tmp:
            r = subprocess.run(["bash", "-c", runner_clear_dir() + '\nclear_dir "$1"', "x", str(Path(tmp) / "none")])
            self.assertEqual(r.returncode, 0)

    def test_runner_stops_when_the_folder_cannot_be_cleared(self):
        self.assertRegex(SCRIPT.read_text(), r'clear_dir "\$W" \|\| \{[^}]*exit 1; \}')


if __name__ == "__main__":
    unittest.main()
