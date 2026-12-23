#!/usr/bin/env python3
"""Codebrief: a daily code-security brief for your git repositories.

For every repository it checks:
  1. SECRETS : credentials anywhere in the git history (gitleaks; values are never shown)
  2. DEPS    : known vulnerabilities in dependencies, at or above SEVERITY (osv-scanner)
  3. CODE    : risky patterns from the H0m3Lab audit checklist (semgrep with the bundled rules)
  4. CI      : GitHub Actions not pinned to a commit SHA, and a failed last CI run on the default branch
  5. DRIFT   : (optional) deployed working copies that no longer match git: uncommitted edits, a commit GitHub does
               not have, or a copy behind both GitHub and the latest release
It marks each finding NEW, still open, or fixed since the last run, and delivers one report.
It only reads: it never changes code, opens pull requests or deploys.

  codebrief.py scan [--no-notify]   one scan now (--no-notify prints the report instead of sending it)
"""
# Called by: entrypoint.sh (once a day), or by hand with `docker compose run --rm codebrief scan`.
# Reads:     environment settings, /config (ignore.txt, extra rules), the repositories, deployed copies named in DRIFT.
# Writes:    DATA only: repos/ (working copies), state/ (findings, lock, audits already shown), reports/, audits/.
# Talks to:  the GitHub API, git remotes, osv-scanner's vulnerability service, AUDIT_URL, and the notifiers in NOTIFY.
# Untrusted: everything inside a scanned repository, the scanners' output about it, and the weekly audit file.
# The text at the top of this file is also the command's help output.
import fcntl
import functools
import hashlib
import hmac
import json
import os
import re
import shutil
import smtplib
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

# --- Settings (all from the environment; .env.example explains them) ---
VERSION = "0.2.1"
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
CHECKS = ("secrets", "deps", "code", "ci")


def env(name, default=""):
    return os.environ.get(name, default).strip()


DATA = Path(env("DATA_DIR", "/data"))
RULES = Path(env("CODEBRIEF_RULES", str(Path(__file__).resolve().parent / "rules")))
EXTRA_RULES = Path(env("CODEBRIEF_EXTRA_RULES", "/config/rules"))
IGNORE_FILE = Path(env("CODEBRIEF_IGNORE", "/config/ignore.txt"))
LABEL = env("CODEBRIEF_LABEL", "my repositories")
SEVERITY = env("SEVERITY", "HIGH").upper()
KEEP_DAYS = int(env("REPORT_KEEP_DAYS", "60") or 60)
AUDIT_URL = env("AUDIT_URL")   # optional: latest.json of the weekly AI audit runner (see README)
AUDIT_KEY = env("AUDIT_KEY")   # optional: shared key; then latest.json must carry a valid latest.json.sig
DRIFT = env("DRIFT")           # optional: name=/path list of deployed working copies, mounted read-only (see README)
TOOL_TIMEOUT = int(env("TOOL_TIMEOUT", "900") or 900)
GITHUB_API = env("GITHUB_API", "https://api.github.com").rstrip("/")
# The lowest CVSS score that counts for each SEVERITY setting.
CVSS_FLOOR = {"CRITICAL": 9.0, "HIGH": 7.0, "MEDIUM": 4.0, "LOW": 0.1}
# For entries without a score: the lowest score of the word the database uses (GitHub says MODERATE for medium).
WORD_SCORE = {**CVSS_FLOOR, "MODERATE": 4.0}


def log(msg):
    print(f"{datetime.now():%Y-%m-%d %H:%M:%S} {msg}", flush=True)


# ---------------------------------------------------------------- repositories

def github(path):
    """GET a GitHub API path; a token (GITHUB_TOKEN) only raises the rate limit."""
    req = urllib.request.Request(GITHUB_API + path, headers={"Accept": "application/vnd.github+json",
                                                             "User-Agent": f"codebrief/{VERSION}"})
    if env("GITHUB_TOKEN"):
        req.add_header("Authorization", "Bearer " + env("GITHUB_TOKEN"))
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


# A repo that appears in both the organization and REPOS is scanned once. Raises when GitHub cannot be reached.
def repo_list():
    """[(name, clone_url, github_slug_or_None)] from GITHUB_ORG (public, not archived, not forks) and REPOS.
    name = the repo's own name, or owner__name when two owners have a repo with the same name (it is also the folder)."""
    out = {}
    org = env("GITHUB_ORG")
    if org:
        page, kind = 1, "orgs"
        while True:
            query = f"{urllib.parse.quote(org, safe='')}/repos?type={'public' if kind == 'orgs' else 'owner'}&per_page=100&page={page}"
            try:
                batch = github(f"/{kind}/{query}")
            except urllib.error.HTTPError as e:
                if e.code != 404 or kind == "users":
                    raise
                kind = "users"   # not an organization: a person's account
                continue
            for r in batch:
                if not r.get("archived") and not r.get("fork"):
                    out[r["full_name"]] = (r["clone_url"], r["full_name"])
            if len(batch) < 100:
                break
            page += 1
    for url in re.split(r"[\s,]+", env("REPOS")):
        if url:
            m = re.match(r"https://github\.com/([^/]+/[^/]+?)(?:\.git)?/?$", url)
            slug = m.group(1) if m else None
            out[slug or url] = (url, slug)
    # Two repositories with one name would share a folder and mix their findings: those get the owner in front.
    # Proven: tests/test_codebrief.py RepoList.test_same_name_under_two_owners.
    short = {full: full.rstrip("/").split("/")[-1].removesuffix(".git") for full in out}
    seen = Counter(short.values())
    return [(short[full] if seen[short[full]] == 1 else re.sub(r"[^A-Za-z0-9._-]+", "__", full), url, slug)
            for full, (url, slug) in sorted(out.items())]


# Children (git and the scanners) read hostile repository content, so they get only what they need to run: never
# SMTP_PASS, GITHUB_TOKEN, NTFY_TOKEN, AUDIT_KEY or any other setting of ours.
# Proven: tests/test_codebrief.py ChildEnvironment (scanner and git).
CHILD_ENV_KEYS = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TMPDIR", "SSL_CERT_FILE", "SSL_CERT_DIR",
                  "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
                  "SEMGREP_SEND_METRICS", "SEMGREP_ENABLE_VERSION_CHECK")


def child_env(**extra):
    return {**{k: os.environ[k] for k in CHILD_ENV_KEYS if k in os.environ}, **extra}


# Run git and return the finished process; the caller checks returncode. A timeout raises TimeoutExpired.
def git(*args, cwd=None, timeout=600):
    # hooks never run on clone/fetch; still: no hooks, no system config, no prompts. Submodules are never fetched.
    return subprocess.run(["git", "-c", "core.hooksPath=/dev/null", *args],
                          cwd=cwd, capture_output=True, text=True, timeout=timeout,
                          env=child_env(GIT_TERMINAL_PROMPT="0", GIT_CONFIG_NOSYSTEM="1"))


def sync(name, url):
    """Fresh copy of the default branch with full history in DATA/repos/<name>. Returns (path, error)."""
    try:
        return sync_copy(name, url)
    except subprocess.TimeoutExpired as e:   # one slow repository must not end the whole scan
        return None, f"git: timed out after {e.timeout:.0f} s"


def sync_copy(name, url):
    path = DATA / "repos" / name
    if (path / ".git").is_dir() and git("config", "--get", "remote.origin.url", cwd=path).stdout.strip() not in ("", url):
        shutil.rmtree(path, ignore_errors=True)   # REPOS now names another owner's repository of the same name
    if (path / ".git").is_dir():
        r = git("fetch", "--quiet", "--prune", "origin", cwd=path)
        if r.returncode == 0:
            r = git("reset", "--quiet", "--hard", "origin/HEAD", cwd=path)
        if r.returncode == 0:
            return path, None
        shutil.rmtree(path, ignore_errors=True)   # broken copy: clone again
    path.parent.mkdir(parents=True, exist_ok=True)
    r = git("clone", "--quiet", "--no-checkout", url, str(path))
    if r.returncode == 0:
        r = git("checkout", "--quiet", cwd=path)
    return (path, None) if r.returncode == 0 else (None, f"git: {r.stderr.strip()[-200:]}")


# ---------------------------------------------------------------- findings

def finding(check, repo, severity, rule, where, title, detail="", fix="", fp=""):
    """One finding. The key leaves out line numbers so an unrelated edit does not make it 'new'."""
    # File names and rule texts can come from the scanned repository: control characters (a newline could add a made-up
    # section to the report) become spaces. Proven: tests/test_codebrief.py HostileRepo.test_newline_in_a_file_name.
    rule, where, title, detail, fix = (re.sub(r"[\x00-\x1f\x7f]+", " ", str(x)) for x in (rule, where, title, detail, fix))
    key = "|".join([check, repo, rule, where.split(":")[0], fp])
    return {"key": key, "check": check, "repo": repo, "severity": severity, "rule": rule, "where": where,
            "title": title, "detail": detail, "fix": fix}


def run_tool(cmd, cwd=None, ok_codes=(0,), empty_is_error=False):
    """Run a scanner, return its stdout. Raises RuntimeError with a short reason on failure."""
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=TOOL_TIMEOUT, env=child_env())
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"{Path(cmd[0]).name}: timed out after {TOOL_TIMEOUT} s")
    except FileNotFoundError:
        raise RuntimeError(f"{cmd[0]} is not installed")
    if p.returncode not in ok_codes or (empty_is_error and not p.stdout.strip()):
        raise RuntimeError(f"{Path(cmd[0]).name} exit {p.returncode}: {(p.stderr or p.stdout).strip()[-200:]}")
    return p.stdout


# Secrets anywhere in the history. gitleaks hides the values (--redact) and only place and rule are copied from its
# result. Proven: tests/test_codebrief.py Secrets.test_secret_value_never_reaches_the_report.
def check_secrets(repo, path):
    with tempfile.NamedTemporaryFile(suffix=".json") as tmp:
        run_tool(["gitleaks", "git", "--no-banner", "--redact", "--exit-code", "0", "--log-level", "error",
                  "--report-format", "json", "--report-path", tmp.name, str(path)])
        data = json.loads(Path(tmp.name).read_text() or "[]")
    out = []
    for f in data:
        # never copy Secret/Match: only where it is and which rule found it
        commit = (f.get("Commit") or "")[:10]
        out.append(finding("secrets", repo, "HIGH", f.get("RuleID", "secret"),
                           f"{f.get('File', '?')}:{f.get('StartLine', '?')}",
                           f"possible secret ({f.get('Description') or f.get('RuleID')}) in commit {commit}",
                           fix="revoke/rotate the credential first, then remove it from the history or mark a "
                               "false positive in .gitleaksignore", fp=commit))
    return out


# "v1.2.3-beta4" -> (1, 2, 3, 4): only the first four numbers count, enough to put versions in order.
def vtuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v or "")[:4])


def best_fix(current, fixed):
    """The nearest fixed version above the current one (same release line first), else the highest known."""
    cur = vtuple(current)
    above = sorted((v for v in fixed if vtuple(v) > cur), key=vtuple)
    return above[0] if above else (max(fixed, key=vtuple) if fixed else None)


def cvss_score(vector_or_score):
    try:
        return float(vector_or_score)
    except (TypeError, ValueError):
        return None


# Known vulnerabilities in lock files, at or above SEVERITY. The scanner groups several ids for the same problem;
# one finding per group. Without a score the database's own word counts (HIGH, ...), and a malicious package (MAL-...) is
# always CRITICAL; a group with neither is left out.
# Proven: tests/test_codebrief.py Deps.test_groups_without_a_score.
def check_deps(repo, path):
    raw = run_tool(["osv-scanner", "scan", "source", "--recursive", "--format", "json", str(path)],
                   ok_codes=(0, 1, 128))   # 1 = vulnerabilities found, 128 = no lock files
    if not raw.strip():
        return []
    data = json.loads(raw)
    floor = CVSS_FLOOR.get(SEVERITY, 7.0)
    out = []
    for res in data.get("results") or []:
        src = os.path.relpath((res.get("source") or {}).get("path", "?"), path)
        for pkg in res.get("packages") or []:
            p = pkg.get("package") or {}
            vulns = {v.get("id"): v for v in pkg.get("vulnerabilities") or []}
            for g in pkg.get("groups") or []:
                ids = g.get("ids") or []
                score, words = cvss_score(g.get("max_severity")), "CVSS "
                if any(str(i).startswith("MAL-") for i in ids + (g.get("aliases") or [])):
                    score, words = 10.0, "MALICIOUS PACKAGE, rated "
                elif score is None:
                    said = {str(((vulns.get(i) or {}).get("database_specific") or {}).get("severity", "")).upper() for i in ids}
                    score = max((WORD_SCORE[w] for w in said if w in WORD_SCORE), default=None)
                    words = "no CVSS score, rated about "
                if score is None or score < floor:
                    continue
                fixed = sorted({ev["fixed"] for i in ids for a in (vulns.get(i) or {}).get("affected", [])
                                for r in a.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev})
                sev = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
                summary = next((vulns[i].get("summary") for i in ids if vulns.get(i, {}).get("summary")), "")
                out.append(finding("deps", repo, sev, ids[0] if ids else "vuln", src,
                                   f"{p.get('name')} {p.get('version')} ({p.get('ecosystem')}): "
                                   f"{', '.join(ids[:3])} {words}{score:g}",
                                   detail=summary[:160],
                                   fix=(f"upgrade to {best_fix(p.get('version'), fixed)} or later" if fixed
                                        else "no fixed version yet"),
                                   fp=f"{p.get('name')}"))
    return out


# Risky patterns: the bundled rules plus optional own rules. Semgrep always prints JSON, so empty output counts as a
# failed check and not as "nothing found". A finding's fix text comes from the rule file.
def check_code(repo, path):
    configs = ["--config", str(RULES)]
    if EXTRA_RULES.is_dir():
        configs += ["--config", str(EXTRA_RULES)]
    raw = run_tool(["semgrep", "scan", *configs, "--json", "--metrics=off", "--disable-version-check", "--quiet",
                    "--timeout", "60", "."], cwd=path, ok_codes=(0, 1), empty_is_error=True)
    out = []
    for r in json.loads(raw).get("results") or []:
        rule = r["check_id"].rsplit(".", 1)[-1]
        rel = r.get("path", "?")
        line = (r.get("start") or {}).get("line", 0)
        try:   # fingerprint = the flagged line's text, so moving code around keeps the same key
            text = (path / rel).read_text(errors="replace").splitlines()[line - 1]
        except (OSError, IndexError):
            text = ""
        sev = {"ERROR": "HIGH", "WARNING": "MEDIUM"}.get((r.get("extra") or {}).get("severity"), "LOW")
        meta = (r.get("extra") or {}).get("metadata") or {}
        msg = " ".join(((r.get("extra") or {}).get("message") or "").split())
        out.append(finding("code", repo, sev, rule, f"{rel}:{line}", msg, fix=meta.get("fix", ""),
                           fp=hashlib.sha1(" ".join(text.split()).encode()).hexdigest()[:10]))
    return out


# Settings files of the scanners that a repository can carry. They are honoured (it is how you mark a false alarm), but the
# report names them, because they can also hide things.
OWN_RULES = (".gitleaks.toml", ".gitleaksignore", ".semgrepignore", "osv-scanner.toml")


def own_rules(path):
    names = [n for n in OWN_RULES if (path / n).is_file()]
    return f"; this repo's own {', '.join(names)} can hide findings" if names else ""


USES = re.compile(r"^\s*-?\s*uses:\s*['\"]?([^\s'\"#]+)", re.M)


def unpinned_actions(text):
    """'owner/action@ref' entries whose ref is not a full commit SHA (local ./ and docker:// skipped)."""
    out = []
    for ref in USES.findall(text):
        if ref.startswith(("./", "docker://")) or "@" not in ref:
            continue
        if not re.fullmatch(r"[0-9a-f]{40}", ref.rsplit("@", 1)[1]):
            out.append(ref)
    return out


RUN_FAILED = ("failure", "timed_out", "startup_failure")


# Actions that are not pinned, and a failed last run on the default branch. slug = "owner/name" on GitHub; None
# (another host) skips the run check. Raises when the GitHub API fails, so the old findings stay.
def check_ci(repo, path, slug):
    out = []
    wf = path / ".github" / "workflows"
    # Links are skipped: one that points at /dev/zero would be read for ever and end every scan.
    # Proven: tests/test_codebrief.py HostileRepo.test_workflow_links_are_never_followed.
    real = wf.is_dir() and not wf.is_symlink() and not wf.parent.is_symlink()
    for f in sorted(wf.glob("*.y*ml")) if real else []:
        if f.is_symlink() or not f.is_file():
            continue
        with open(f, encoding="utf-8", errors="replace") as fh:
            text = fh.read(1_000_000)
        for ref in unpinned_actions(text):
            out.append(finding("ci", repo, "MEDIUM", "action-not-pinned", f"{f.relative_to(path)}",
                               f"{ref} is not pinned to a commit SHA (a moved tag changes what CI runs)",
                               fix=f"uses: {ref.rsplit('@', 1)[0]}@<full sha> # {ref.rsplit('@', 1)[1]}", fp=ref))
    if slug:
        info = github(f"/repos/{slug}")
        # The newest run of every workflow that ended in a real result: a run still going or cancelled, or another
        # workflow that passed later, must not make a failure look fixed. Proven: tests/test_codebrief.py FailedRuns.
        query = f"runs?branch={urllib.parse.quote(info['default_branch'])}&status=completed&exclude_pull_requests=true&per_page="
        runs = github(f"/repos/{slug}/actions/{query}100").get("workflow_runs") or []
        newest = {}

        def take(some):   # newest first
            for r in some:
                if r.get("conclusion") in ("success", *RUN_FAILED):
                    newest.setdefault(str(r.get("path") or "").split("@")[0], r)
        take(runs)
        if len(runs) >= 100:   # a busy workflow can push a quiet one off the page: ask for that one by name
            for f in sorted(wf.glob("*.y*ml")) if real else []:
                if f".github/workflows/{f.name}" not in newest:
                    take(github(f"/repos/{slug}/actions/workflows/{urllib.parse.quote(f.name)}/{query}10").get("workflow_runs") or [])
        for wfile, r in sorted(newest.items()):
            # a workflow that was deleted since stays "failed" for ever: only files that are still there count
            if r["conclusion"] not in RUN_FAILED or not (real and Path(wfile).parent.as_posix() == ".github/workflows"
                                                        and (wf / Path(wfile).name).is_file()):
                continue
            out.append(finding("ci", repo, "MEDIUM", "ci-failed", wfile,
                               f"last run of {Path(wfile).name} on {info['default_branch']} failed: {(r.get('display_title') or '')[:80]}",
                               detail=r.get("html_url", ""), fix="open the run and fix the failing job"))
    return out


# ---------------------------------------------------------------- drift (deployed copies vs git)

def drift_list():
    """[(name, path)] from DRIFT ('name=/path', comma or space separated). name = the repo's name when it is one."""
    out = []
    for item in re.split(r"[\s,]+", DRIFT):
        if not item:
            continue
        name, sep, path = item.partition("=")
        if not sep or not re.fullmatch(r"[A-Za-z0-9._-]{1,100}", name) or not path.startswith("/"):
            raise ValueError(f"DRIFT entry '{item[:60]}' is not name=/absolute/path")
        out.append((name, Path(path)))
    return out


def git_home(path, *args):
    # A deployed copy usually belongs to another user (safe.directory) and is mounted read-only (no optional
    # locks, so status never writes the index). Its own config may not start a program: fsmonitor off, hooks off,
    # and every filter driver it defines blanked (`git status` runs a filter's clean command on changed files).
    # Proven: tests/test_codebrief.py Drift.test_filter_driver_never_runs (filters) and
    # Drift.test_repo_config_cannot_start_a_program (fsmonitor). Hooks off: (untested).
    base = ["--no-optional-locks", "-c", "safe.directory=*", "-c", "core.fsmonitor=false"]
    r = git(*base, "config", "--get-regexp", r"^filter\.", cwd=path, timeout=60)   # reading config runs nothing
    names = dict.fromkeys(m.group(1) for line in r.stdout.splitlines() if (m := re.match(r"filter\.(.+)\.[A-Za-z]+ ", line)))
    blank = [a for n in names for key in ("clean", "smudge", "process") for a in ("-c", f"filter.{n}.{key}=")]
    return git(*base, *blank, *args, cwd=path, timeout=120)


def changed_files(porcelain_z):
    """Paths from `git status --porcelain=v1 -z` (a rename/copy entry is followed by its old path, skipped)."""
    out, parts, i = set(), porcelain_z.split("\0"), 0
    while i < len(parts):
        e = parts[i]
        if len(e) > 3:
            out.add(e[3:])
            if e[0] in "RC":
                i += 1
        i += 1
    return sorted(out)


def check_drift(name, path, synced):
    """A deployed copy that no longer matches git. synced = Codebrief's own copy of the same repo from GitHub, or None
    (a local-only repo: then only uncommitted edits are checked). Only reads; untracked files are not counted."""
    if not (path / ".git").exists():
        raise RuntimeError("not a git working copy (mount the folder that holds .git, read-only)")
    r = git_home(path, "status", "--porcelain=v1", "-z", "--untracked-files=no")
    if r.returncode:
        raise RuntimeError(f"git status: {r.stderr.strip()[-200:]}")
    out = []
    files = changed_files(r.stdout)
    if files:
        shown = ", ".join(files[:5]) + (f" and {len(files) - 5} more" if len(files) > 5 else "")
        out.append(finding("drift", name, "MEDIUM", "uncommitted-changes", "deployed copy",
                           f"{len(files)} file(s) changed but not committed: {shown}",
                           fix="commit what is live (or discard it), so the next build from git does not lose it"))
    r = git_home(path, "rev-parse", "--verify", "HEAD^{commit}")
    if r.returncode:
        raise RuntimeError(f"git rev-parse: {r.stderr.strip()[-200:]}")
    head = r.stdout.strip()
    if synced is None:
        return out
    if git("cat-file", "-e", f"{head}^{{commit}}", cwd=synced).returncode:
        out.append(finding("drift", name, "MEDIUM", "not-on-github", "deployed copy",
                           f"the deployed copy is on commit {head[:10]}, which the published repository does not have",
                           fix="push that commit, or check out a published one"))
        return out
    tip = git("rev-parse", "HEAD", cwd=synced).stdout.strip()
    behind = git("rev-list", "--count", f"{head}..{tip}", cwd=synced).stdout.strip()
    latest = git("describe", "--tags", "--abbrev=0", tip, cwd=synced).stdout.strip()
    at_latest = bool(latest) and latest in git("tag", "--points-at", head, cwd=synced).stdout.split()
    if head != tip and not at_latest and behind.isdigit() and int(behind) > 0:
        out.append(finding("drift", name, "LOW", "behind", "deployed copy",
                           f"the deployed copy is {behind} commit(s) behind the published repository"
                           + (f" and not on its latest release {latest}" if latest else ""),
                           fix="update it (deploy the latest release)"))
    return out


# ---------------------------------------------------------------- state + report

def load_ignores():
    """Lines in ignore.txt: a finding key (or its start) to hide. '#' starts a comment."""
    if not IGNORE_FILE.is_file():
        return []
    return [ln.split("#", 1)[0].strip() for ln in IGNORE_FILE.read_text().splitlines() if ln.split("#", 1)[0].strip()]


# Proven: tests/test_codebrief.py Compare (new/open/fixed, and test_failed_check_keeps_old_findings).
def compare(prev, current, failed):
    """Split into new / open / fixed. A finding from a check that failed this run is carried over, not 'fixed'.
    prev: {key: finding}, current: [finding], failed: {(repo, check)}. Returns (new, still, fixed, state)."""
    state, new, still = {}, [], []
    for f in current:
        state[f["key"]] = f
        (still if f["key"] in prev else new).append(f)
    fixed = []
    for k, f in prev.items():
        if k in state:
            continue
        if (f["repo"], f["check"]) in failed:
            state[k] = f
            still.append(f)
        else:
            fixed.append(f)
    return new, still, fixed, state


def sort_key(f):
    return (SEV_ORDER.get(f["severity"], 9), f["repo"], f["check"], f["where"])


def fmt(f):
    s = f"[{f['severity']}] {f['repo']} {f['check']} {f['where']}: {f['title']} ({f['rule']})"
    if f.get("detail"):
        s += f"\n    {f['detail']}"
    if f.get("fix"):
        s += f"\n    fix: {f['fix']}"
    return s


def weekly_audit(later=None):
    """The weekly AI audit's result, once per run date: (section lines, agent) or ([], None) if nothing new.
    A run where every agent was skipped is reported once too, with the reasons.
    With AUDIT_KEY set, the file must match latest.json.sig (HMAC-SHA256 of its exact bytes, written by the runner),
    so someone on the network can neither fake a report nor hide one; an older date than one already shown is ignored.
    later = a list: "this one was shown" is put there as a function to call once the report has been delivered."""
    # Without a key, anyone on the path of a plain-http fetch could fake the report, so that setup is refused.
    # Proven: tests/test_codebrief.py WeeklyAudit.test_plain_http_without_key_is_refused; the signature and replay checks
    # below: test_forged_or_unsigned_report_is_refused, test_older_date_never_shown_after_a_newer_one.
    host = (urllib.parse.urlsplit(AUDIT_URL).hostname or "").lower()
    if not AUDIT_KEY and AUDIT_URL.lower().startswith("http://") and host not in ("localhost", "127.0.0.1", "::1"):
        raise ValueError("AUDIT_URL is plain http and AUDIT_KEY is empty: set AUDIT_KEY (or use https)")
    with urllib.request.urlopen(AUDIT_URL, timeout=20) as r:
        raw = r.read(2_000_000)
    if AUDIT_KEY:
        with urllib.request.urlopen(AUDIT_URL + ".sig", timeout=20) as r:
            sig = r.read(200).decode("ascii", "replace").strip()
        want = hmac.new(AUDIT_KEY.encode(), raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig.encode(), want.encode()):
            raise ValueError("latest.json signature does not match AUDIT_KEY (report ignored)")
    data = json.loads(raw.decode("utf-8"))
    date, agent = str(data.get("date") or ""), data.get("agent")
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        return [], None
    seen_file = DATA / "state" / "audits-seen.json"
    seen = json.loads(seen_file.read_text()) if seen_file.is_file() else []
    if date in seen or (seen and date < max(seen)):    # an old (replayed) report never hides a newer one
        return [], None
    agent = re.sub(r"[^a-z0-9-]", "", str(agent or "").lower())[:20] or None
    skipped = [str(s)[:300] for s in (data.get("skipped") or [])][:10]
    report = str(data.get("report") or "")[:200_000]
    if agent:
        (DATA / "audits").mkdir(exist_ok=True)
        (DATA / "audits" / f"{date}-{agent}.md").write_text(report)
        title = f"==== Weekly AI audit by {agent} ({date}): findings are leads, prove each one before fixing ===="
        lines = ["", title, report.strip() or "(empty report)"]
    else:
        lines = ["", f"==== Weekly AI audit ({date}): no agent produced a report ===="]
    if skipped:
        lines += ["Skipped this week:"] + [f"- {s}" for s in skipped]
    remember = functools.partial(seen_file.write_text, json.dumps((seen + [date])[-60:]))
    remember() if later is None else later.append(remember)
    return lines, agent or "none"


# The plain-text report. Problems (checks that did not run) get their own section, so they never look like a clean result.
def build_report(new, still, fixed, checked, problems, first_run, audit_lines=()):
    lines = [f"Codebrief {VERSION} for {LABEL}, {datetime.now():%Y-%m-%d}. Nothing was changed."]
    if first_run:
        lines.append("First run: everything found is listed as open; from tomorrow on, new findings are marked NEW.")
    for title, items in (("NEW", new), ("Still open", still), ("Fixed since the last run", fixed)):
        lines += ["", f"==== {title} ({len(items)}) ===="]
        lines += [fmt(f) for f in sorted(items, key=sort_key)] or ["(none)"]
    lines += list(audit_lines)
    if problems:
        lines += ["", "==== Problems (these checks did not run; their old findings are kept) ===="] + problems
    lines += ["", "==== Checked ===="] + checked
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------- delivery

# Returns True only when every channel worked. smtplib and urllib are used, so no secret is ever an argument of a program.
def deliver(subject, text):
    """NOTIFY = comma list of smtp, ntfy, webhook, stdout. Secrets never go on a command line."""
    ok = True
    for target in [t.strip() for t in (env("NOTIFY") or "stdout").split(",") if t.strip()]:
        try:
            if target == "stdout":
                print(subject + "\n" + text, flush=True)
            elif target == "smtp":
                send_mail(subject, text)
            elif target == "ntfy":
                req = urllib.request.Request(env("NTFY_URL"), data=text.encode(), method="PUT",
                                             headers={"Title": subject, "Filename": f"codebrief-{datetime.now():%F}.txt"})
                if env("NTFY_TOKEN"):
                    req.add_header("Authorization", "Bearer " + env("NTFY_TOKEN"))
                urllib.request.urlopen(req, timeout=60).read()
            elif target == "webhook":
                req = urllib.request.Request(env("WEBHOOK_URL"), data=json.dumps({"subject": subject, "text": text}).encode(),
                                             headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=60).read()
            else:
                log(f"unknown NOTIFY target '{target}'")
                ok = False
                continue
            if target != "stdout":
                log(f"report sent via {target}: {subject}")
        except Exception as e:   # one broken channel must not stop the others
            log(f"{target} delivery failed: {e}")
            ok = False
    return ok


def send_mail(subject, text):
    """SMTP_URL smtps://host:465 (TLS) or smtp://host:587 (STARTTLS required)."""
    u = urllib.parse.urlsplit(env("SMTP_URL"))
    msg = EmailMessage()
    msg["From"] = f"Codebrief <{env('MAIL_FROM')}>"
    msg["To"] = env("MAIL_TO")
    msg["Subject"] = subject
    msg["Date"] = formatdate(localtime=True)
    msg["Message-ID"] = make_msgid("codebrief")
    msg.set_content(text)
    ctx = ssl.create_default_context()
    if u.scheme == "smtps":
        s = smtplib.SMTP_SSL(u.hostname, u.port or 465, context=ctx, timeout=60)
    else:
        s = smtplib.SMTP(u.hostname, u.port or 587, timeout=60)
        s.starttls(context=ctx)
    with s:
        if env("SMTP_USER"):
            s.login(env("SMTP_USER"), env("SMTP_PASS"))
        s.send_message(msg)


# ---------------------------------------------------------------- main

# One full scan: sync every repo, run the checks, compare with the last run, save, report. A failing check is written down
# in problems/failed and the scan goes on. Returns 0, or 1 when a channel failed.
def scan(notify=True):
    (DATA / "state").mkdir(parents=True, exist_ok=True)
    (DATA / "reports").mkdir(parents=True, exist_ok=True)
    # Only one scan at a time: two would overwrite each other's working copies and state.
    lock = open(DATA / "state" / "lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        log("a scan is already running")
        return 0
    state_file = DATA / "state" / "findings.json"
    prev = json.loads(state_file.read_text()) if state_file.is_file() else {}
    first_run = not state_file.is_file()
    ignores = load_ignores()
    current, failed, problems, checked, sync_failed, scanned = [], set(), [], [], set(), 0
    try:
        repos = repo_list()
    except Exception as e:
        repos, problems = [], [f"repository list: {e}"]
        # no repo was checked: every earlier finding is carried over, never "fixed" (drift compares with those repos)
        failed.update((f["repo"], f["check"]) for f in prev.values())
    for name, url, slug in repos:
        t0 = time.time()
        path, err = sync(name, url)
        if err:
            problems.append(f"{name}: {err}")
            failed.update((name, c) for c in CHECKS)
            sync_failed.add(name)
            continue
        counts = []
        for check in CHECKS:
            try:
                found = {"secrets": lambda: check_secrets(name, path), "deps": lambda: check_deps(name, path),
                         "code": lambda: check_code(name, path), "ci": lambda: check_ci(name, path, slug)}[check]()
                found = [f for f in {x["key"]: x for x in found}.values()   # one line per key
                         if not any(f["key"].startswith(i) for i in ignores)]
                current += found
                counts.append(f"{check} {len(found)}")
            except Exception as e:
                failed.add((name, check))
                problems.append(f"{name} {check}: {e}")
                counts.append(f"{check} ?")
        checked.append(f"{name}: {', '.join(counts)} ({time.time() - t0:.0f} s){own_rules(path)}")
        scanned += 1
        log(f"{name}: {', '.join(counts)}")
    try:
        drift = drift_list()
    except ValueError as e:
        drift, problems = [], problems + [f"drift: {e}"]
        failed.update((f["repo"], "drift") for f in prev.values() if f["check"] == "drift")   # not checked, so not fixed
    # --- Deployed copies: compared with the published copy that was just synced ---
    synced_ok = {n for n, _, _ in repos} - sync_failed
    for name, path in drift:
        repo_copy = DATA / "repos" / name
        if name in sync_failed:
            failed.add((name, "drift"))     # its published copy did not sync: keep the old drift findings
        try:
            found = [f for f in check_drift(name, path, repo_copy if name in synced_ok else None)
                     if not any(f["key"].startswith(i) for i in ignores)]
            current += found
            checked.append(f"{name} (deployed copy): drift {len(found)}")
        except Exception as e:
            failed.add((name, "drift"))
            problems.append(f"{name} drift: {e}")
    new, still, fixed, state = compare(prev, current, failed)
    if first_run:
        # On the first run everything would be NEW; list it as open instead.
        still, new = still + new, []
    audit_lines, audit_agent, later = [], None, []
    if AUDIT_URL:
        try:
            audit_lines, audit_agent = weekly_audit(later)
        except Exception as e:
            problems.append(f"weekly audit pickup: {e}")
    text = build_report(new, still, fixed, checked, problems, first_run, audit_lines)
    # a report printed by hand gets its own file: the one that was sent today stays
    (DATA / "reports" / f"{datetime.now():%F}{'' if notify else '-preview'}.txt").write_text(text)
    cutoff = time.time() - KEEP_DAYS * 86400
    for old in (DATA / "reports").glob("*.txt"):
        if old.stat().st_mtime < cutoff:
            old.unlink()
    worst = min((SEV_ORDER.get(f["severity"], 9) for f in new), default=None)
    subject = (f"Codebrief {LABEL}: {len(new)} new" + (f" ({[k for k, v in SEV_ORDER.items() if v == worst][0]})"
               if new else "") + f", {len(still)} open, {len(fixed)} fixed"
               + (f", weekly audit by {audit_agent}" if audit_agent else "") + (", PROBLEMS" if problems else ""))
    if not notify:
        print(subject + "\n" + text)
        return 0
    ok = deliver(subject, text)
    # Delivered: from now on these findings are known. A report nobody got, or one printed by hand (--no-notify), does not
    # use up the NEW marks or the weekly audit. Through a temp file and a rename, so a crash never leaves half a file.
    # Proven: tests/test_codebrief.py EndToEnd.test_state_only_after_delivery.
    if ok:
        tmp = state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(state, indent=1, sort_keys=True))
        tmp.replace(state_file)
        for remember in later:
            remember()
    # The heartbeat means "the scan ran and the report went out". It is also sent when single checks had problems, but not
    # when no repository could be checked at all. A failed heartbeat is only logged.
    if ok and scanned and env("HEARTBEAT_URL"):
        try:
            urllib.request.urlopen(env("HEARTBEAT_URL"), timeout=10).read()
        except Exception as e:
            log(f"heartbeat failed: {e}")
    return 0 if ok else 1


# Command line: scan [--no-notify] or version. Anything else prints the help and returns 2.
def main(argv):
    if argv[:1] == ["scan"] and not set(argv[1:]) - {"--no-notify"}:   # a mistyped option must not send a report
        return scan(notify="--no-notify" not in argv)
    if argv[:1] == ["version"]:
        print(VERSION)
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
