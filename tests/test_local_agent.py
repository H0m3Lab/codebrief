"""Unit tests for audit/local_agent.py with a fake OpenAI-compatible endpoint (no model needed)."""
import importlib.util
import io
import json
import os
import tempfile
import threading
import unittest
from contextlib import redirect_stdout, redirect_stderr
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("local_agent", ROOT / "audit" / "local_agent.py")
la = importlib.util.module_from_spec(spec)
spec.loader.exec_module(la)

ANSWER = """Some chatter before.
## Findings
| Severity | Repo | File:line | Defect | Evidence (code path) | Fix |
|---|---|---|---|---|---|
| HIGH | app | app.py:1 | example | `x` | fix it |
## Questions
- app.py:2 worth a look
## Checked clean
- app: fine
"""


class Fake(BaseHTTPRequestHandler):
    seen, fail = [], False

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        Fake.seen.append(body)
        if Fake.fail:
            self.send_response(500)
            self.end_headers()
            return
        out = json.dumps({"choices": [{"message": {"content": ANSWER}}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def log_message(self, *a):
        pass


class LocalAgent(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv = HTTPServer(("127.0.0.1", 0), Fake)
        threading.Thread(target=cls.srv.serve_forever, daemon=True).start()
        cls.url = f"http://127.0.0.1:{cls.srv.server_port}/v1/chat/completions"

    @classmethod
    def tearDownClass(cls):
        cls.srv.shutdown()

    def setUp(self):
        Fake.seen, Fake.fail = [], False
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.repos, self.secret = t / "repos", t / "outside-secret.txt"
        self.secret.write_text("SECRET-OUTSIDE-THE-REPOS")
        app = self.repos / "app"
        (app / ".git").mkdir(parents=True)
        (app / ".git" / "config").write_text("GIT-INTERNALS")
        (app / "app.py").write_text("print('hi')\n")
        (app / "big.py").write_text("x = 1\n" * 3000)
        (app / "logo.png").write_bytes(b"\x89PNG\0\0binary")
        (app / "link.txt").symlink_to(self.secret)
        (app / "linkdir").symlink_to(t)
        (self.repos / "FILES.txt").write_text("listing")
        self.prompt = t / "prompt.md"
        self.prompt.write_text("AUDIT PROMPT")

    def tearDown(self):
        self.tmp.cleanup()

    def run_agent(self, **envs):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"CODEBRIEF_LOCAL_URL": self.url, "CODEBRIEF_LOCAL_MODEL": "m", **envs}), \
                redirect_stdout(out), redirect_stderr(err):
            rc = la.main([str(self.repos), str(self.prompt)])
        return rc, out.getvalue(), err.getvalue()

    def test_report_in_the_runner_format(self):
        rc, out, _ = self.run_agent()
        self.assertEqual(rc, 0)
        self.assertTrue(out.startswith("## Findings\n"))
        self.assertIn("| HIGH | app | app.py:1 |", out)
        self.assertIn("- app.py:2 worth a look", out)
        self.assertIn("- app: read by the local model in 1 part(s)", out)
        self.assertNotIn("chatter", out)

    def test_only_regular_text_files_inside_the_repo_are_sent(self):
        self.run_agent()
        sent = json.dumps(Fake.seen)
        self.assertIn("app.py", sent)
        self.assertNotIn("SECRET-OUTSIDE-THE-REPOS", sent)     # symlinked file
        self.assertNotIn("outside-secret", sent)               # symlinked folder
        self.assertNotIn("GIT-INTERNALS", sent)
        self.assertNotIn("PNG", sent)
        self.assertEqual(Fake.seen[0]["model"], "m")
        self.assertNotIn("tools", Fake.seen[0])

    def test_parts_stay_under_the_limit(self):
        rc, out, _ = self.run_agent(CODEBRIEF_LOCAL_MAX_CHARS="5000")
        self.assertEqual(rc, 0)
        self.assertGreater(len(Fake.seen), 1)
        for body in Fake.seen:
            code = body["messages"][1]["content"].split("\n\n", 1)[1]
            self.assertLessEqual(len(code), 5000)

    def test_a_failed_request_fails_the_run(self):
        Fake.fail = True
        rc, out, err = self.run_agent()
        self.assertEqual(rc, 1)
        self.assertEqual(out, "")
        self.assertIn("request failed", err)

    def test_no_url_means_no_run(self):
        out, err = io.StringIO(), io.StringIO()
        with mock.patch.dict(os.environ, {"CODEBRIEF_LOCAL_URL": ""}), redirect_stdout(out), redirect_stderr(err):
            self.assertEqual(la.main([str(self.repos), str(self.prompt)]), 1)
        self.assertEqual(Fake.seen, [])


if __name__ == "__main__":
    unittest.main()
