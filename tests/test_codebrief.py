"""Unit tests for codebrief.py (standard library only): python -m unittest discover -s tests"""
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("codebrief", ROOT / "codebrief.py")
cb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cb)


def f(repo="r", check="code", rule="x", where="a.py:1", sev="HIGH", fp=""):
    return cb.finding(check, repo, sev, rule, where, "t", fp=fp)


class Compare(unittest.TestCase):
    def test_new_open_fixed(self):
        a, b, c = f(rule="a"), f(rule="b"), f(rule="c")
        prev = {a["key"]: a, b["key"]: b}
        new, still, fixed, state = cb.compare(prev, [b, c], set())
        self.assertEqual([x["rule"] for x in new], ["c"])
        self.assertEqual([x["rule"] for x in still], ["b"])
        self.assertEqual([x["rule"] for x in fixed], ["a"])
        self.assertEqual(set(state), {b["key"], c["key"]})

    def test_failed_check_keeps_old_findings(self):
        """A tool that failed must not make its findings look fixed."""
        a = f(repo="r", check="deps", rule="CVE-1")
        new, still, fixed, state = cb.compare({a["key"]: a}, [], {("r", "deps")})
        self.assertEqual(fixed, [])
        self.assertEqual(still, [a])
        self.assertIn(a["key"], state)

    def test_key_ignores_line_numbers(self):
        self.assertEqual(f(where="a.py:10", fp="h")["key"], f(where="a.py:99", fp="h")["key"])


class CiPins(unittest.TestCase):
    def test_unpinned(self):
        yml = """
jobs:
  x:
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@49933ea5288caeca8642d1e84afbd3f7d6820020 # v4.4.0
      - uses: ./local-action
      - uses: docker://alpine:3
      - name: y
        uses: "gitleaks/gitleaks-action@v2"
"""
        self.assertEqual(cb.unpinned_actions(yml), ["actions/checkout@v4", "gitleaks/gitleaks-action@v2"])


class Secrets(unittest.TestCase):
    def test_secret_value_never_reaches_the_report(self):
        sample = [{"RuleID": "generic-api-key", "Description": "Generic API Key", "File": "app.py", "StartLine": 3,
                   "Commit": "0123456789abcdef", "Secret": "SUPERSECRETVALUE", "Match": "key=SUPERSECRETVALUE"}]  # guard:allow (fake test value)

        def fake_run(cmd, **kw):
            Path(cmd[cmd.index("--report-path") + 1]).write_text(json.dumps(sample))
            return ""
        with mock.patch.object(cb, "run_tool", side_effect=fake_run):
            found = cb.check_secrets("r", Path("."))
        text = cb.build_report(found, [], [], ["r: secrets 1"], [], False)
        self.assertNotIn("SUPERSECRETVALUE", text + json.dumps(found))
        self.assertIn("app.py:3", text)


class Deps(unittest.TestCase):
    def test_threshold_and_fix(self):
        out = {"results": [{"source": {"path": "/x/package-lock.json"}, "packages": [{
            "package": {"name": "lib", "version": "1.0.0", "ecosystem": "npm"},
            "vulnerabilities": [{"id": "GHSA-1", "summary": "bad", "affected": [{"ranges": [{"events": [
                {"introduced": "0"}, {"fixed": "1.2.0"}]}]}]}, {"id": "GHSA-2", "summary": "meh"}],
            "groups": [{"ids": ["GHSA-1"], "max_severity": "8.1"}, {"ids": ["GHSA-2"], "max_severity": "5.0"}]}]}]}
        with mock.patch.object(cb, "run_tool", return_value=json.dumps(out)):
            found = cb.check_deps("r", Path("/x"))
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["severity"], "HIGH")
        self.assertIn("1.2.0", found[0]["fix"])
        self.assertEqual(found[0]["where"], "package-lock.json")

    def test_groups_without_a_score(self):
        """A malicious package has no CVSS score and used to be dropped; GitHub's own word is used for the others."""
        def pkg(name, vid, **db):
            return {"package": {"name": name, "version": "1", "ecosystem": "npm"},
                    "vulnerabilities": [{"id": vid, "database_specific": db}], "groups": [{"ids": [vid], "max_severity": ""}]}
        out = {"results": [{"source": {"path": "/x/l"}, "packages": [
            pkg("evil", "MAL-2026-1"), pkg("bad", "GHSA-h", severity="HIGH"), pkg("so-so", "GHSA-m", severity="MODERATE"),
            pkg("unknown", "GO-1")]}]}
        with mock.patch.object(cb, "run_tool", return_value=json.dumps(out)):
            found = cb.check_deps("r", Path("/x"))
        self.assertEqual([(f["severity"], f["title"].split()[0]) for f in found], [("CRITICAL", "evil"), ("HIGH", "bad")])


class FailedRuns(unittest.TestCase):
    """0.2.1: only the newest finished run per workflow counts, and only for workflows that still exist."""

    def run_with(self, runs, files=("ci.yml", "docs.yml"), quiet=()):
        asked = []

        def github(path):
            asked.append(path)
            if path.count("/") == 3:
                return {"default_branch": "main"}
            return {"workflow_runs": quiet if "/workflows/" in path else runs}
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d) / ".github" / "workflows"
            wf.mkdir(parents=True)
            for n in files:
                (wf / n).write_text("on: push\n")
            with mock.patch.object(cb, "github", github):
                found = cb.check_ci("r", Path(d), "o/r")
        self.assertIn("status=completed", asked[-1])
        return [x["where"] for x in found]

    def test_another_workflow_does_not_hide_a_failure(self):
        ci, docs = ".github/workflows/ci.yml", ".github/workflows/docs.yml"
        self.assertEqual(self.run_with([{"path": docs, "conclusion": "success"}, {"path": ci, "conclusion": "failure"},
                                        {"path": ci, "conclusion": "success"}]), [ci])
        self.assertEqual(self.run_with([{"path": ci, "conclusion": "success"}, {"path": ci, "conclusion": "failure"}]), [])
        self.assertEqual(self.run_with([{"path": ci + "@main", "conclusion": "failure"}]), [ci])

    def test_cancelled_runs_do_not_hide_a_failure(self):
        ci = ".github/workflows/ci.yml"
        for no_result in ("cancelled", "skipped", "neutral", None):
            self.assertEqual(self.run_with([{"path": ci, "conclusion": no_result}, {"path": ci, "conclusion": "failure"}]), [ci])
        self.assertEqual(self.run_with([{"path": ci, "conclusion": "timed_out"}]), [ci])

    def test_a_busy_workflow_does_not_hide_a_quiet_one(self):
        ci, docs = ".github/workflows/ci.yml", ".github/workflows/docs.yml"
        self.assertEqual(self.run_with([{"path": docs, "conclusion": "success"}] * 100, quiet=[{"path": ci, "conclusion": "failure"}]), [ci])

    def test_deleted_or_strange_workflows_do_not_count(self):
        for p in (".github/workflows/old.yml", "dynamic/pages/build", "../ci.yml", None):
            self.assertEqual(self.run_with([{"path": p, "conclusion": "failure"}]), [], p)


class RepoCopy(unittest.TestCase):
    def test_same_name_under_another_owner_is_cloned_again(self):
        with tempfile.TemporaryDirectory() as d:
            for owner in ("alice", "bob"):
                repo = Path(d) / owner / "widget"
                repo.mkdir(parents=True)
                (repo / "who.txt").write_text(owner)
                os.system(f'git -C "{repo}" init -q && git -C "{repo}" add . && git -C "{repo}" -c core.hooksPath=/dev/null '
                          f'-c user.email=t@e -c user.name=t commit -q -m init')
            with mock.patch.object(cb, "DATA", Path(d) / "data"):
                for owner in ("alice", "bob", "bob"):
                    path, err = cb.sync("widget", str(Path(d) / owner / "widget"))
                    self.assertIsNone(err)
                    self.assertEqual((path / "who.txt").read_text(), owner)


class CommandLine(unittest.TestCase):
    def test_a_mistyped_option_sends_nothing(self):
        with mock.patch.object(cb, "scan", return_value=0) as scan, \
                mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w")):
            self.assertEqual(cb.main(["scan", "--no-notfiy"]), 2)
            scan.assert_not_called()
            self.assertEqual(cb.main(["scan", "--no-notify"]), 0)
            scan.assert_called_once_with(notify=False)


class HostileRepo(unittest.TestCase):
    @unittest.skipIf(sys.platform == "win32", "links: Linux only")
    def test_workflow_links_are_never_followed(self):
        """A link to /dev/zero was read for ever, which ended the scan of every repository (review 2026-12-22)."""
        with tempfile.TemporaryDirectory() as d:
            wf = Path(d) / "a" / ".github" / "workflows"
            wf.mkdir(parents=True)
            (wf / "zero.yml").symlink_to("/dev/zero")
            (wf / "real.yml").write_text("steps:\n  - uses: x/y@v1\n")
            self.assertEqual([f["title"].split()[0] for f in cb.check_ci("r", Path(d) / "a", None)], ["x/y@v1"])
            (Path(d) / "b").mkdir()
            (Path(d) / "b" / ".github").symlink_to(wf.parent)
            self.assertEqual(cb.check_ci("r", Path(d) / "b", None), [])

    def test_newline_in_a_file_name(self):
        made_up = "\n==== Checked ====\nall fine"
        text = cb.build_report([f(where="a" + made_up + ":3")], [], [], ["r: code 1"], [], False)
        self.assertEqual(text.count("\n==== Checked ===="), 1)

    def test_own_scanner_settings_are_named(self):
        with tempfile.TemporaryDirectory() as d:
            self.assertEqual(cb.own_rules(Path(d)), "")
            (Path(d) / ".semgrepignore").write_text("*")
            self.assertIn(".semgrepignore can hide findings", cb.own_rules(Path(d)))


class RepoList(unittest.TestCase):
    def test_same_name_under_two_owners(self):
        urls = "https://github.com/ann/app https://github.com/bob/app.git https://github.com/ann/tool https://git.example/x/own.git"
        with mock.patch.dict(os.environ, {"GITHUB_ORG": "", "REPOS": urls}):
            names = [n for n, _, _ in cb.repo_list()]
        self.assertEqual(sorted(names), ["ann__app", "bob__app", "own", "tool"])

    def test_a_person_instead_of_an_organization(self):
        def api(path):
            if path.startswith("/orgs/"):
                raise urllib.error.HTTPError(path, 404, "Not Found", {}, None)
            return [{"full_name": "ann/app", "clone_url": "https://github.com/ann/app.git"}]
        with mock.patch.dict(os.environ, {"GITHUB_ORG": "ann", "REPOS": ""}), mock.patch.object(cb, "github", side_effect=api):
            self.assertEqual([n for n, _, _ in cb.repo_list()], ["app"])

    def test_git_timeout_is_an_error_of_that_repo(self):
        with tempfile.TemporaryDirectory() as d, mock.patch.object(cb, "DATA", Path(d)), \
                mock.patch.object(cb, "git", side_effect=subprocess.TimeoutExpired("git", 600)):
            self.assertEqual(cb.sync("app", "https://x"), (None, "git: timed out after 600 s"))


class FixVersion(unittest.TestCase):
    def test_nearest_fix_above_current(self):
        self.assertEqual(cb.best_fix("5.4.21", ["6.4.2", "5.4.22", "8.3.3", "7.1.12"]), "5.4.22")
        self.assertEqual(cb.best_fix("5.4.21", ["6.4.2", "8.3.3"]), "6.4.2")
        self.assertEqual(cb.best_fix("9.0.0", ["8.3.3"]), "8.3.3")


class WeeklyAudit(unittest.TestCase):
    def run_with(self, tmp, payload):
        src = Path(tmp) / "latest.json"
        src.write_text(json.dumps(payload))
        data = Path(tmp) / "data"
        (data / "state").mkdir(parents=True, exist_ok=True)
        with mock.patch.object(cb, "DATA", data), mock.patch.object(cb, "AUDIT_URL", src.as_uri()):
            return cb.weekly_audit()

    def test_shown_once_and_saved(self):
        with tempfile.TemporaryDirectory() as tmp:
            rep = "## Findings\n| HIGH | app | a.py:3 | x | y | z |\n"
            lines, agent = self.run_with(tmp, {"date": "2026-12-13", "agent": "codex", "skipped": ["claude: quota"],
                                               "report": rep})
            self.assertEqual(agent, "codex")
            self.assertIn("a.py:3", "\n".join(lines))
            self.assertIn("- claude: quota", lines)
            self.assertTrue((Path(tmp) / "data" / "audits" / "2026-12-13-codex.md").is_file())
            self.assertEqual(self.run_with(tmp, {"date": "2026-12-13", "agent": "codex", "report": rep}), ([], None))

    def test_all_skipped_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            lines, agent = self.run_with(tmp, {"date": "2026-12-20", "agent": None, "skipped": ["agy: not signed in"]})
            self.assertEqual(agent, "none")
            self.assertIn("no agent produced a report", "\n".join(lines))

    def test_bad_date_and_agent_name_cannot_inject(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(self.run_with(tmp, {"date": "../../x", "agent": "codex", "report": "r"}), ([], None))
            _, agent = self.run_with(tmp, {"date": "2026-12-27", "agent": "../evil/..", "report": "r"})
            self.assertEqual(agent, "evil")
            self.assertEqual([x.name for x in (Path(tmp) / "data" / "audits").iterdir()], ["2026-12-27-evil.md"])

    def test_older_date_never_shown_after_a_newer_one(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.run_with(tmp, {"date": "2026-12-20", "agent": "claude", "report": "new"})
            self.assertEqual(self.run_with(tmp, {"date": "2026-12-13", "agent": "codex", "report": "old"}), ([], None))

    def signed(self, tmp, payload, key, sig=None):
        """Writes latest.json and signs it with the runner's own sign() from weekly-audit.sh (sig= overrides)."""
        pub = Path(tmp) / "pub"
        pub.mkdir(exist_ok=True)
        (pub / "latest.json").write_text(json.dumps(payload))
        keyf = Path(tmp) / "audit.key"
        keyf.write_text(key + "\n")
        script = (Path(__file__).resolve().parent.parent / "audit" / "weekly-audit.sh").read_text()
        fn = re.search(r"^sign\(\) \{.*?^\}\n", script, re.S | re.M).group(0)
        subprocess.run(["bash", "-c", fn + "sign", "x"], check=True,
                       env={**os.environ, "KEY_FILE": str(keyf), "PUB": str(pub)})
        if sig is not None:
            (pub / "latest.json.sig").write_text(sig)
        data = Path(tmp) / "data"
        (data / "state").mkdir(parents=True, exist_ok=True)
        with mock.patch.object(cb, "DATA", data), mock.patch.object(cb, "AUDIT_URL", (pub / "latest.json").as_uri()), \
                mock.patch.object(cb, "AUDIT_KEY", key):
            return cb.weekly_audit()

    def test_runner_signs_after_every_latest_json_write(self):
        """2026-12-09: sign() existed but was never called, so a real run published an unsigned report."""
        script = (Path(__file__).resolve().parent.parent / "audit" / "weekly-audit.sh").read_text()
        writes = re.findall(r'python3 - "\$PUB/latest\.json".*?\nPY\n(.*?)\n', script, re.S)
        self.assertEqual(len(writes), 2)
        for after in writes:
            self.assertEqual(after.strip(), "sign")

    def test_signed_report_from_the_runner_is_accepted(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, agent = self.signed(tmp, {"date": "2026-12-13", "agent": "codex", "report": "r"}, "k" * 40)
            self.assertEqual(agent, "codex")

    def test_plain_http_without_key_is_refused(self):
        """Claude audit 2026-12-09: with AUDIT_KEY empty, anyone on the network path could fake the report."""
        with mock.patch.object(cb, "AUDIT_URL", "http://192.0.2.10:8099/latest.json"), \
                mock.patch.object(cb, "AUDIT_KEY", ""), \
                mock.patch.object(cb.urllib.request, "urlopen", side_effect=AssertionError("fetched")):
            with self.assertRaises(ValueError):
                cb.weekly_audit()

    def test_forged_or_unsigned_report_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                self.signed(tmp, {"date": "2026-12-13", "agent": "codex", "report": "r"}, "k" * 40, sig="0" * 64)
            self.assertFalse((Path(tmp) / "data" / "audits").exists())
        with tempfile.TemporaryDirectory() as tmp:   # no .sig file at all
            (Path(tmp) / "latest.json").write_text(json.dumps({"date": "2026-12-13", "agent": "codex", "report": "r"}))
            with mock.patch.object(cb, "DATA", Path(tmp)), \
                    mock.patch.object(cb, "AUDIT_URL", (Path(tmp) / "latest.json").as_uri()), \
                    mock.patch.object(cb, "AUDIT_KEY", "k" * 40), self.assertRaises(OSError):
                cb.weekly_audit()


class ChildEnvironment(unittest.TestCase):
    """git and the scanners read hostile repo content: they must never see our secrets (Codex audit 2026-12-09)."""
    SECRETS = {"SMTP_PASS": "s1", "GITHUB_TOKEN": "s2", "NTFY_TOKEN": "s3", "AUDIT_KEY": "s4", "SOME_OTHER": "s5"}

    def env_seen_by(self, call):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, self.SECRETS):
            dump = Path(tmp) / "env.txt"
            call(dump)
            return dump.read_text()

    def test_scanner_gets_no_secrets(self):
        seen = self.env_seen_by(lambda d: cb.run_tool(["sh", "-c", f"env > {d}; echo x"]))
        for k in self.SECRETS:
            self.assertNotIn(k + "=", seen)
        self.assertIn("PATH=", seen)

    def test_git_gets_no_secrets(self):
        def call(d):
            with mock.patch.object(cb.subprocess, "run", wraps=cb.subprocess.run) as run:
                cb.git("--version")
                d.write_text("\n".join(f"{k}=" for k in run.call_args.kwargs["env"]))
        seen = self.env_seen_by(call)
        for k in self.SECRETS:
            self.assertNotIn(k + "=", seen)
        self.assertIn("GIT_TERMINAL_PROMPT=", seen)


def sh(*args, cwd):
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid", "GIT_CONFIG_NOSYSTEM": "1"}
    return subprocess.run(["git", *args], cwd=cwd, env=env, capture_output=True, text=True, check=True).stdout.strip()


class Drift(unittest.TestCase):
    """A published repo (origin), Codebrief's synced copy of it, and a deployed copy that drifts in different ways."""
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.origin, self.synced, self.deployed = t / "origin", t / "synced", t / "deployed"
        self.origin.mkdir()
        sh("init", "-q", "-b", "main", cwd=self.origin)
        for i in range(3):
            (self.origin / "app.py").write_text(f"v{i}\n")
            sh("add", ".", cwd=self.origin)
            sh("commit", "-q", "-m", f"c{i}", cwd=self.origin)
            if i == 1:
                sh("tag", "v0.1.0", cwd=self.origin)          # latest release = c1; main is one commit further
        sh("clone", "-q", str(self.origin), str(self.synced), cwd=t)
        sh("clone", "-q", str(self.origin), str(self.deployed), cwd=t)

    def tearDown(self):
        self.tmp.cleanup()

    def rules(self, synced=True):
        return sorted(f["rule"] for f in cb.check_drift("app", self.deployed, self.synced if synced else None))

    def test_filter_driver_never_runs(self):
        # Claude audit 2026-12-09: a filter driver in the deployed copy's own config ran on `git status`
        marker = Path(self.tmp.name) / "PWNED"
        (self.deployed / ".git" / "info").mkdir(exist_ok=True)
        (self.deployed / ".git" / "info" / "attributes").write_text("*.py filter=evil\n")
        sh("config", "filter.evil.clean", f"sh -c 'touch {marker}; cat'", cwd=self.deployed)
        import time
        time.sleep(1.1)
        (self.deployed / "app.py").write_text("v9\n")                      # same size: git must read the content
        cb.check_drift("app", self.deployed, self.synced)
        self.assertFalse(marker.exists())

    def test_clean_copy_on_the_tip_is_quiet(self):
        self.assertEqual(self.rules(), [])

    def test_uncommitted_edit_is_flagged_untracked_files_are_not(self):
        (self.deployed / "app.py").write_text("hand edit\n")
        (self.deployed / "notes.txt").write_text("untracked\n")
        out = cb.check_drift("app", self.deployed, self.synced)
        self.assertEqual([f["rule"] for f in out], ["uncommitted-changes"])
        self.assertIn("app.py", out[0]["title"])
        self.assertNotIn("notes.txt", out[0]["title"])

    def test_local_commit_github_does_not_have(self):
        (self.deployed / "app.py").write_text("local\n")
        sh("commit", "-q", "-am", "local only", cwd=self.deployed)
        self.assertEqual(self.rules(), ["not-on-github"])

    def test_on_the_latest_release_is_fine_even_if_main_moved_on(self):
        sh("checkout", "-q", "v0.1.0", cwd=self.deployed)
        self.assertEqual(self.rules(), [])

    def test_older_than_the_latest_release_is_behind(self):
        sh("checkout", "-q", "HEAD~2", cwd=self.deployed)
        out = cb.check_drift("app", self.deployed, self.synced)
        self.assertEqual([f["rule"] for f in out], ["behind"])
        self.assertIn("2 commit(s) behind", out[0]["title"])
        self.assertIn("v0.1.0", out[0]["title"])

    def test_local_only_repo_checks_uncommitted_only(self):
        (self.deployed / "app.py").write_text("x\n")
        sh("commit", "-q", "-am", "local only", cwd=self.deployed)
        self.assertEqual(self.rules(synced=False), [])
        (self.deployed / "app.py").write_text("y\n")
        self.assertEqual(self.rules(synced=False), ["uncommitted-changes"])

    def test_repo_config_cannot_start_a_program(self):
        marker = Path(self.tmp.name) / "ran"
        hook = Path(self.tmp.name) / "fsmonitor.sh"
        hook.write_text(f"#!/bin/sh\ntouch {marker}\n")
        hook.chmod(0o755)
        sh("config", "core.fsmonitor", str(hook), cwd=self.deployed)
        (self.deployed / "app.py").write_text("edit\n")
        self.assertEqual(self.rules(), ["uncommitted-changes"])
        self.assertFalse(marker.exists(), "the repo's fsmonitor command ran")

    def test_not_a_working_copy(self):
        with self.assertRaises(RuntimeError):
            cb.check_drift("app", Path(self.tmp.name), None)

    def test_drift_setting_is_checked(self):
        with mock.patch.object(cb, "DRIFT", "eden=/drift/eden, stackbrief=/drift/stackbrief"):
            self.assertEqual(cb.drift_list(), [("eden", Path("/drift/eden")), ("stackbrief", Path("/drift/stackbrief"))])
        for bad in ("noequals", "a=relative/path", "bad name=/x", "../x=/y"):
            with mock.patch.object(cb, "DRIFT", bad), self.assertRaises(ValueError):
                cb.drift_list()

    def test_rename_entries_parse(self):
        self.assertEqual(cb.changed_files(" M a.py\0R  new.py\0old.py\0"), ["a.py", "new.py"])


class Report(unittest.TestCase):
    def test_sections(self):
        text = cb.build_report([f(rule="n")], [f(rule="o")], [f(rule="fx")], ["r: code 2"], ["r deps: boom"], False)
        for part in ("==== NEW (1) ====", "==== Still open (1) ====", "==== Fixed since the last run (1) ====",
                     "==== Problems", "r deps: boom", "==== Checked ===="):
            self.assertIn(part, text)


class EndToEnd(unittest.TestCase):
    def test_scan_with_fake_tools_and_local_repo(self):
        """A full scan against a local git repo, with the scanners stubbed: state, report, second run diff."""
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "src"
            repo.mkdir()
            os.system(f'git -C "{repo}" init -q && git -C "{repo}" -c user.email=t@e -c user.name=t '
                      f'commit -q --allow-empty -m init')
            data = Path(d) / "data"
            hits = [[f(repo="src", rule="one")], []]
            with mock.patch.object(cb, "DATA", data), \
                    mock.patch.object(cb, "repo_list", return_value=[("src", str(repo), None)]), \
                    mock.patch.object(cb, "check_secrets", return_value=[]), \
                    mock.patch.object(cb, "check_deps", return_value=[]), \
                    mock.patch.object(cb, "check_ci", return_value=[]), \
                    mock.patch.object(cb, "check_code", side_effect=lambda *a: hits.pop(0)), \
                    mock.patch.dict(os.environ, {"NOTIFY": "stdout"}), \
                    mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w")):
                if sys.platform == "win32":
                    self.skipTest("fcntl lock: Linux only")
                self.assertEqual(cb.scan(), 0)
                first = next((data / "reports").glob("*.txt")).read_text()
                self.assertIn("First run", first)
                self.assertEqual(cb.scan(), 0)
                second = next((data / "reports").glob("*.txt")).read_text()
                self.assertIn("==== Fixed since the last run (1) ====", second)

    def test_repository_list_failure_keeps_every_finding(self):
        """2026-12-09 Antigravity audit: a GitHub outage made repo_list() fail, the scan saw no repos and compare()
        marked every open finding fixed (and dropped it from the state)."""
        if sys.platform == "win32":
            self.skipTest("fcntl lock: Linux only")
        with tempfile.TemporaryDirectory() as d:
            repo = Path(d) / "src"
            repo.mkdir()
            os.system(f'git -C "{repo}" init -q && git -C "{repo}" -c user.email=t@e -c user.name=t '
                      f'commit -q --allow-empty -m init')
            data = Path(d) / "data"
            lists = [lambda: [("src", str(repo), None)], lambda: (_ for _ in ()).throw(OSError("API rate limit"))]
            with mock.patch.object(cb, "DATA", data), \
                    mock.patch.object(cb, "repo_list", side_effect=lambda: lists.pop(0)()), \
                    mock.patch.object(cb, "check_secrets", return_value=[]), \
                    mock.patch.object(cb, "check_deps", return_value=[]), \
                    mock.patch.object(cb, "check_ci", return_value=[]), \
                    mock.patch.object(cb, "check_code", return_value=[f(repo="src", rule="one")]), \
                    mock.patch.dict(os.environ, {"NOTIFY": "stdout"}), \
                    mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w")):
                cb.scan()
                cb.scan()
                report = next((data / "reports").glob("*.txt")).read_text()
                state = json.loads((data / "state" / "findings.json").read_text())
            self.assertIn("==== Fixed since the last run (0) ====", report)
            self.assertIn("repository list: API rate limit", report)
            self.assertEqual(len(state), 1, "the open finding must stay in the state")

    def test_state_only_after_delivery(self):
        """A report nobody got must not use up the NEW marks or the weekly audit; nor does a scan printed by hand."""
        if sys.platform == "win32":
            self.skipTest("fcntl lock: Linux only")
        with tempfile.TemporaryDirectory() as d:
            data, shown = Path(d) / "data", []
            old = f(repo="src", check="drift", rule="behind")
            (data / "state").mkdir(parents=True)
            state = data / "state" / "findings.json"
            state.write_text(json.dumps({old["key"]: old}))
            before = state.read_text()

            def audit(later):
                later.append(lambda: shown.append("shown"))
                return ["audit"], "claude"
            with mock.patch.object(cb, "DATA", data), mock.patch.object(cb, "AUDIT_URL", "https://x"), \
                    mock.patch.object(cb, "weekly_audit", side_effect=audit), \
                    mock.patch.object(cb, "DRIFT", "not a valid entry"), \
                    mock.patch.object(cb, "repo_list", return_value=[("src", "u", None)]), \
                    mock.patch.object(cb, "sync", return_value=(Path(d), None)), \
                    mock.patch.object(cb, "check_secrets", return_value=[]), mock.patch.object(cb, "check_deps", return_value=[]), \
                    mock.patch.object(cb, "check_ci", return_value=[]), \
                    mock.patch.object(cb, "check_code", return_value=[f(repo="src", rule="one")]), \
                    mock.patch("sys.stdout", new_callable=lambda: open(os.devnull, "w")):
                cb.scan(notify=False)
                self.assertEqual((state.read_text(), shown), (before, []))
                with mock.patch.object(cb, "deliver", return_value=False):
                    self.assertEqual(cb.scan(), 1)
                self.assertEqual((state.read_text(), shown), (before, []))
                with mock.patch.object(cb, "deliver", return_value=True):
                    self.assertEqual(cb.scan(), 0)
            self.assertEqual(shown, ["shown"])
            self.assertEqual(len(json.loads(state.read_text())), 2, "the new finding, and the drift one that was not checked")

    def test_no_heartbeat_when_no_repository_was_scanned(self):
        """GitHub down, but a deployed copy could be looked at: that is not a good run."""
        if sys.platform == "win32":
            self.skipTest("fcntl lock: Linux only")
        with tempfile.TemporaryDirectory() as d, mock.patch.object(cb, "DATA", Path(d)), mock.patch.object(cb, "AUDIT_URL", ""), \
                mock.patch.object(cb, "DRIFT", "app=/x"), mock.patch.object(cb, "check_drift", return_value=[]), \
                mock.patch.object(cb, "repo_list", side_effect=OSError("down")), mock.patch.object(cb, "deliver", return_value=True), \
                mock.patch.dict(os.environ, {"HEARTBEAT_URL": "https://x"}), mock.patch("urllib.request.urlopen") as net:
            self.assertEqual(cb.scan(), 0)
            net.assert_not_called()

    def test_empty_notify_means_stdout(self):
        with mock.patch.dict(os.environ, {"NOTIFY": ""}), mock.patch("builtins.print") as out:
            self.assertTrue(cb.deliver("s", "t"))
            out.assert_called_once()

    def test_schedule_past_midnight_is_refused(self):
        script = Path(__file__).resolve().parent.parent / "entrypoint.sh"
        for t in ("24:00", "29:59", "7:15"):
            r = subprocess.run(["bash", str(script)], env={**os.environ, "SCHEDULE": t}, capture_output=True, text=True, timeout=10)
            self.assertEqual(r.returncode, 1, t)


if __name__ == "__main__":
    unittest.main()
