# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Weekly audit runner: the agent reads repository content someone else may have written, so it must not be able to
  hand out its own logins. Claude Code's file tools are now denied the home folder (where the logins live; proven:
  before, a Glob listed `.credentials.json`), and a new leak guard (`audit/leak_guard.py`, tested) withholds any
  report that contains a value from the agents' credential files or anything token-shaped. The systemd example
  shows how to hide everything else on the host, and limits the results page to the Codebrief host by IP.
  Found by the first weekly audit itself.

### Added
- Daily scan of every public repository of a GitHub organization (`GITHUB_ORG`) and/or a list of clone URLs
  (`REPOS`): full-history secret scan (gitleaks, redacted), dependency vulnerabilities at or above `SEVERITY`
  with the nearest fixed version (osv-scanner), bundled semgrep rules, unpinned GitHub Actions and a failed
  last CI run.
- Rule pack (`rules/`): 10 rules for Python, JavaScript/TypeScript and shell from the H0m3Lab audit checklist,
  each with must-flag and must-stay-quiet test cases, plus `tests/replay-2026-11-audit.sh`, which proves the
  rules catch the real bugs of the 2026-11 audit and stay quiet on their fixes.
- Report with NEW / still open / fixed sections; a check that fails keeps its old findings instead of
  marking them fixed. `config/ignore.txt` hides accepted findings.
- Weekly AI audit (`audit/`): a runner that has a different agent each week (Claude Code, Codex, Antigravity)
  audit every public repository of the organization read-only by its `AUDIT.md`, skipping agents that are out of
  quota or not signed in. `AUDIT_URL` adds each new result once to the daily report.
- Delivery by email, ntfy, webhook or stdout; optional heartbeat URL. Hardened container (read-only, no
  capabilities, non-root).
