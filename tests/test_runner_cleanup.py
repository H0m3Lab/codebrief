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


class LeakGuardFiles(unittest.TestCase):
    """2026-12-09: the guard got the whole ~/.gemini folder, which holds Antigravity's conversation history (repo text),
    so every agent's report was withheld for quoting code. Only real login files may be listed."""

    def test_default_credential_list_names_files_not_agent_folders(self):
        m = re.search(r'CODEBRIEF_CRED_FILES:-([^}]*)\}', SCRIPT.read_text())
        entries = m.group(1).split()
        self.assertTrue(entries)
        for e in entries:
            self.assertNotRegex(e, r"/\.(gemini|codex|claude)/?$", f"{e} is a whole agent folder")
            self.assertRegex(e, r"\.(json|key)$|oauth-token$|credential-user-scope$", e)


class Links(unittest.TestCase):
    """A link inside a repo must not lead an agent out of the clones."""

    def test_a_link_in_a_repo_is_cloned_as_text(self):
        line = next(x for x in SCRIPT.read_text().splitlines() if " clone -q " in x)
        opts = re.findall(r"-c (core\.symlinks=\S+)", line)
        self.assertEqual(opts, ["core.symlinks=false"])
        with tempfile.TemporaryDirectory() as tmp:
            src, dst = Path(tmp) / "src", Path(tmp) / "dst"
            src.mkdir()
            os.symlink("/etc/hostname", src / "notes.md")
            g = ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.hooksPath=/dev/null"]
            for cmd in (["init", "-q"], ["add", "."], ["commit", "-qm", "x"]):
                subprocess.run(g + cmd, cwd=src, check=True)
            subprocess.run(["git", "-c", opts[0], "clone", "-q", str(src), str(dst)], check=True)
            self.assertFalse((dst / "notes.md").is_symlink())
            self.assertEqual((dst / "notes.md").read_text(), "/etc/hostname")

    def test_every_agent_is_killed_when_it_ignores_the_stop(self):
        runs = re.findall(r"timeout (\S+ \S+) .*(?:claude|codex|agy|python3) ", SCRIPT.read_text())
        self.assertTrue(len(runs) >= 4 and all(x == "-k 60" for x in runs), runs)


class SkippedReason(unittest.TestCase):
    """The end of a skipped agent's error output is published, so it goes through the leak guard (review 2026-12-22)."""

    def reason(self, err):
        fn = re.search(r"^why_skipped\(\) \{.*?^\}$", SCRIPT.read_text(), re.M | re.S).group(0)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "codex.err").write_text(err)
            r = subprocess.run(["bash", "-c", fn + "\nCRED_FILES=(); why_skipped codex"], capture_output=True, text=True,
                               env={**os.environ, "W": tmp, "HERE": str(SCRIPT.parent)})
        return r.stdout.strip()

    def test_normal_error_is_shown(self):
        self.assertEqual(self.reason("quota reached\n"), "quota reached")

    def test_token_is_withheld(self):
        self.assertEqual(self.reason("here: ghp_" + "c" * 36), "its error output was withheld")   # guard:allow gitleaks:allow


if __name__ == "__main__":
    unittest.main()
