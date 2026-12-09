# CLAUDE.md: Codebrief

Guide for AI coding agents (and humans) working on this repository. Organization rules:
https://github.com/H0m3Lab/.github/blob/main/STANDARDS.md
Every review and release follows its **Security review** checklist (prove every "can't" with a test,
route list with auth, pattern checklist, full-repo audit by a different model before each minor release).

## Purpose

Codebrief sends a daily security brief about git repositories: secrets in the history, vulnerable
dependencies, risky code patterns (bundled semgrep rules) and CI problems, marked NEW / still open / fixed.
It is Stackbrief's sibling (Stackbrief = running containers, Codebrief = the code). It only reads.

## Architecture

One Python process (`codebrief.py`, standard library only) driving three pinned tools:

- `repo_list()` → GitHub org listing (`GITHUB_ORG`) + `REPOS`; `sync()` keeps a full-history copy per repo in
  `DATA/repos/<name>` (fetch + hard reset; git hooks off, no submodules).
- Checks, one function each, all returning `finding()` dicts: `check_secrets()` (gitleaks, `--redact`; never copy
  `Secret`/`Match`), `check_drift()` (optional `DRIFT` deployed copies vs git), `check_deps()` (osv-scanner, CVSS floor from `SEVERITY`, `best_fix()`), `check_code()`
  (semgrep with `rules/` + optional `/config/rules`), `check_ci()` (`unpinned_actions()` + GitHub API last run).
- `compare()` splits into new / open / fixed. A check that raised keeps its previous findings (never "fixed").
  Finding keys leave out line numbers (code fingerprint = the flagged line's text).
- `build_report()` → `deliver()` (smtp via smtplib, ntfy, webhook, stdout) → heartbeat.
- `entrypoint.sh`: daily scheduler (`SCHEDULE`), same shape as Stackbrief's.
- `weekly_audit()`: fetches the weekly runner's `latest.json` (`AUDIT_URL`), shows each run date once
  (`state/audits-seen.json`), keeps reports in `data/audits/`. Agent names and dates from it are sanitized.
- `audit/weekly-audit.sh` (separate host with signed-in agent CLIs): rotation, read-only clones, AUDIT.md prompt,
  fixed Markdown format. The agents only read; never give them write or shell rules.

## Repository layout

```
codebrief.py                  the whole app
entrypoint.sh                 daily scheduler; `scan [--no-notify]`, `version`
rules/<lang>.yml              semgrep rules; rules/<lang>.<ext> = their test cases (semgrep --test)
tests/test_codebrief.py       unit tests (unittest, scanners stubbed)
tests/replay-2026-11-audit.sh rules vs real pre-fix / fixed commits of the H0m3Lab repos
Dockerfile                    python slim + git + gitleaks + osv-scanner (sha256-checked) + semgrep (pinned)
compose.yaml                  hardened service (read-only, cap_drop ALL, tmpfs home uid 1000)
config/ignore.txt.example     accepted findings (real file git-ignored)
.semgrepignore                keeps the rule test cases out of Codebrief's own scan
audit/weekly-audit.sh         weekly AI audit runner (rotating agent, read-only clones) + systemd examples
audit/local_agent.py          the local model's turn: sends repo text files to an OpenAI-compatible endpoint, no tools
```

## Commands

| Task | Command |
|---|---|
| Unit tests | `python -m unittest discover -s tests` (Linux; uses fcntl) |
| Lint | `pipx run ruff==0.8.4 check --select E9,F63,F7,F82,F401,F841 --target-version py312 --exclude rules .` |
| Rule tests | `docker run --rm -v "$PWD:/src" -w /src semgrep/semgrep:1.188.0 semgrep --test --metrics=off rules/` |
| Audit replay | `docker run --rm -v "$PWD:/src" -w /src --entrypoint bash semgrep/semgrep:1.188.0 tests/replay-2026-11-audit.sh` |
| Docker image | `docker build -t codebrief:local .` |
| One scan, printed | `docker compose run --rm codebrief scan --no-notify` |

CI runs all of these plus a gitleaks history scan. Keep it green.

## Configuration

All settings are environment variables read at the top of `codebrief.py`; README settings table and
`.env.example` list them. A new setting needs a safe default, both docs, and a CHANGELOG line.

## Conventions

- Standard library only in `codebrief.py`; tools are pinned in the Dockerfile (binaries with sha256).
- A new rule needs must-flag (`# ruleid:`) and must-stay-quiet (`# ok:`) cases, and should be proven on real
  code (add a case to the replay script when a real bug is the source).
- A rule that fires on fixed code is a false positive: tighten it with a test case, don't ignore it.

## Data safety (do not break)

- Never print a secret value: gitleaks runs with `--redact`, and findings never copy `Secret`/`Match`.
- A failed check must never mark findings as fixed (`compare()` + test).
- Codebrief never writes to the scanned repositories' remotes and never runs their code.

## Security

- Credentials only from env; never on a command line (smtplib/urllib, not curl).
- The container stays read-only, non-root, `cap_drop: ALL`, `no-new-privileges`.

## Releases

Semantic versioning; the version is `VERSION` in `codebrief.py`. CHANGELOG `[Unreleased]` → version section,
bump, commit, tag `vX.Y.Z`, GitHub release with that section as notes.
