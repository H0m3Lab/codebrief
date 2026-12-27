# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.2.3] - 2026-12-27

### Fixed
- Fewer false alarms from the Python code rules. No longer reported:
  - a Content-Length limit behind a middleware that already refuses chunked requests with 411;
  - `ssh`, `sshd`, `ssh-keygen`, `nvidia-smi` and `openssl x509` started without their own environment, and scripts in a top-level `bench/`;
  - a forwarded header used only together with a flag that the same class sets from the sender's address, or only compared
    with the browser's `Origin`.

## [0.2.2] - 2026-12-23

### Security
- Weekly audit: links inside an audited repository are cloned as plain text, so an agent cannot be led to files outside the clones.

### Fixed
- Weekly audit: an agent that ignores the stop signal at its time limit is killed a minute later.

## [0.2.1] - 2026-12-22

### Fixed
- A failed CI run was reported as fixed while a newer run was still going, or when another workflow passed after it. Each
  workflow is looked at on its own now, finished runs only. Known "ci-failed" findings show up once more as NEW.
- Changing the owner of a repository in `REPOS` (same name) went on scanning the old one.
- `scan --no-notify` replaced the report that was sent that day; it writes `<date>-preview.txt` now. A mistyped option prints
  the help instead of sending a report, and `--help` no longer starts the daily loop.
- A `SCHEDULE` between 02:00 and 03:00 scanned without a pause on the day the clocks go forward.

### Docs
- Weekly audit: `leak_guard.py` and `local_agent.py` have to be copied too; without them every report was withheld.

## [0.2.0] - 2026-12-22

### Security
- A scanned repository could stop every scan with a workflow file that is a link to `/dev/zero`. Links are skipped now.
- A line break in a file name could add a made-up section to the report.
- Weekly audit runner: the error output of a skipped agent is published too, and now goes through the leak guard. A login
  folder that can't be opened withholds the report.

### Changed
- What counts as known (the NEW marks and the weekly audit) is saved only once the report was delivered. A failed mail, or
  a scan printed with `--no-notify`, no longer uses them up.
- Two repositories with the same name under different owners get their own folder and name (`owner__name`). If you have
  such a pair, its findings show once as fixed and once as new.
- The report names a repository's own scanner settings (`.gitleaksignore`, `.semgrepignore`, ...), because they can hide
  findings.
- The heartbeat is not sent when no repository could be checked at all.
- `docker stop` is immediate, and the container has a health check (can it write its data folder?).

### Fixed
- Malicious packages (`MAL-...`) and other entries without a CVSS score were never reported.
- One repository whose git call timed out ended the whole scan.
- Deployed-copy findings were marked fixed when GitHub's list or the `DRIFT` setting could not be read.
- `GITHUB_ORG` now also takes a person's account, as the README said.
- `SCHEDULE=24:00` and later passed the check and then scanned without a pause; it is refused now.
- Weekly audit runner: a repository that could not be downloaded is named in the report, the local agent names the files
  it did not read, and a login file the leak guard can't check withholds the report.

### Docs
- Plain-English code comments, section by section (no code changes).

### Security
- Drift check: `git status` in a deployed copy still ran a filter driver defined in that copy's own config (the
  comment said its config could not start a program). Every filter it defines is now blanked for Codebrief's git
  calls (test with a planted driver).
- A plain-http `AUDIT_URL` without `AUDIT_KEY` is refused: anyone on the network path could have faked the weekly
  audit section. (Both: Claude weekly audit 2026-12-09.)
- Weekly audit runner: Claude was allowed `Read` for every path except the home folder, so a prompt injection in an
  audited repo could make it quote any file the service user can read. It may now read only the repos (Grep and Glob
  included). Proven with a marker file next to the repos: read before, blocked after. Codex keeps its profile (a
  read rule inside a denied folder does not work); the systemd unit hides the rest of `/srv`.
- A failed repository list (GitHub outage or rate limit) no longer marks every open finding as fixed.
- Weekly audit runner: the leak guard was given the whole `~/.gemini` folder, which holds Antigravity's conversation
  history (repo text), so every agent's report was withheld for quoting code. It now gets only the agents' login
  files. A same-day rerun also audited stale clones (read-only folders could not be removed); fixed.
- Weekly audit runner: the agent reads repository content someone else may have written, so it must not be able to
  hand out its own logins. Claude Code's file tools are now denied the home folder (where the logins live; proven:
  before, a Glob listed `.credentials.json`), and a new leak guard (`audit/leak_guard.py`, tested) withholds any
  report that contains a value from the agents' credential files or anything token-shaped. The systemd example
  shows how to hide everything else on the host, and limits the results page to the Codebrief host by IP.
  Found by the first weekly audit itself.
- Weekly audit runner, Codex and Antigravity: their read-only modes still let them read their own login files (proven
  with a test file). Codex now runs with a permission profile that denies the home folder (`--sandbox read-only`
  replaced it and allowed the whole disk), and Antigravity may only `read_file` inside the repos, with no shell. On
  Ubuntu 24.04 Codex's sandbox could not start at all; `audit/apparmor/` has the profile that lets it.
- Weekly audit results are plain HTTP: with the new `AUDIT_KEY` the runner signs `latest.json` (HMAC-SHA256) and
  Codebrief refuses unsigned, forged or older reports, so nobody on the network can fake or hide one.
- git and the scanners read repository content someone else wrote, yet they got Codebrief's whole environment
  (SMTP_PASS, GITHUB_TOKEN, NTFY_TOKEN, AUDIT_KEY). They now get only PATH, HOME, locale, time zone, TLS and proxy
  settings (tested). Found by the weekly AI audit (Codex).

### Added
- Nine rules from the 2026-12 weekly AI audits (child processes with the full environment, host matching by
  substring, untrusted forwarded headers, option lists parsed by every second word, body limits that miss
  chunked bodies, child stdin without an error handler, security checks on the raw URL, capability URLs on a
  command line, `127.*` loopback globs). Each is replayed against the real code before and after its fix.
- Drift check (`DRIFT`, off by default): compares the working copies you actually run, mounted read-only, with git:
  uncommitted edits, a commit the published repository does not have, or a copy behind both the repository and its
  latest release. The repo's own `core.fsmonitor` cannot start a program (tested).
- Weekly audit: the local model slot (`audit/local_agent.py`, off until `local-model.enabled` and
  `CODEBRIEF_LOCAL_URL` are set). The model gets no tools; the helper sends it the repositories' text files in parts
  (never symlinks or `.git`, tested) through any OpenAI-compatible endpoint and merges the answers.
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
