<p align="center"><img src="docs/logo.svg" alt="Codebrief logo" width="120"></p>

# Codebrief

A daily security brief for your own code. Codebrief checks your git repositories every morning and sends
one short report:

- **Secrets:** credentials anywhere in the git history (gitleaks). The values are never shown.
- **Dependencies:** known vulnerabilities at or above your threshold, with the nearest fixed version
  (osv-scanner).
- **Code:** risky patterns from a real security audit checklist (bundled semgrep rules, see below).
- **CI:** GitHub Actions not pinned to a commit SHA, and a failed last run on the default branch.
- **Drift (optional):** the copies you actually run no longer matching git: edits that were never committed,
  a commit the published repository does not have, or a copy behind both the repository and its latest release.

Each finding is marked **NEW**, **still open** or **fixed since the last run**. Codebrief only reads: it never
changes your code, opens pull requests or deploys anything.

It is the sibling of [Stackbrief](https://github.com/H0m3Lab/stackbrief), which does the same for the
containers you run.

## Example

```
Codebrief my repositories: 1 new (HIGH), 3 open, 1 fixed
Codebrief 0.1.0 for my repositories, 2026-12-08. Nothing was changed.

==== NEW (1) ====
[HIGH] my-app code server.js:76: The queue chain is extended with .then() and no .catch(). One rejected job
rejects the chain: every later job is skipped and Node may exit on the unhandled rejection. ... (js-queue-without-catch)
    fix: chain = chain.then(job).catch(log)

==== Still open (3) ====
[HIGH] my-app deps package-lock.json: somelib 1.2.0 (npm): GHSA-xxxx-xxxx-xxxx CVSS 7.5 (GHSA-xxxx-xxxx-xxxx)
    fix: upgrade to 1.2.4 or later
...
==== Checked ====
my-app: secrets 0, deps 1, code 1, ci 2 (5 s)
```

## The rules

`rules/` holds the semgrep rules. They come from the checklist in the H0m3Lab
[audit procedure](https://github.com/H0m3Lab/.github/blob/main/AUDIT.md):

| Rule | Finds |
|---|---|
| `py-write-route-before-auth` | a POST/PUT/PATCH/DELETE branch in an `http.server` handler with no auth check before it |
| `py-token-compare-not-constant-time` | a request header compared to a secret with `==` / `!=` |
| `py-secret-in-fstring` | a token/password setting put straight into a text |
| `py-host-suffix-match` | a host matched with a bare `endswith()` (`example.com` also matches `evil-example.com`) |
| `py-subprocess-shell-true` | `subprocess` with `shell=True` |
| `js-queue-without-catch` | a promise queue (`chain = chain.then(...)`) with no `.catch()` |
| `js-trust-proxy-everyone` | `trustProxy: true` / `trust proxy` for every client |
| `js-child-gets-full-env` | a child process given `process.env` |
| `js-secret-compare-not-constant-time` | a secret compared with `===` / `!==` |
| `sh-secret-on-command-line` | a token or password passed to `curl` as an argument |
| `py-subprocess-full-env` | a child process started without `env=` (it inherits every key and password) |
| `py-host-substring-match` | a host or tracker matched by substring (`s in host`) |
| `py-forwarded-header-untrusted` | `X-Forwarded-Proto/For` read in a function that never checks who sent it |
| `py-split-every-second-word` | an option list checked by splitting on several separators and taking `[::2]` |
| `py-body-limit-content-length-only` | a body limit (ASGI/framework apps) that reads only `Content-Length` (chunked bodies get past) |
| `js-child-stdin-without-error-handler` | writing to a child's stdin with no `'error'` listener (EPIPE crashes the server) |
| `js-security-check-on-raw-url` | an auth or redaction decision on the raw `req.url` (encoded paths get past) |
| `sh-capability-url-on-command-line` | a webhook / heartbeat / ntfy URL passed to a program as an argument |
| `sh-loopback-glob` | `127.*` as a loopback glob (matches `127.example.com`) |

The second group comes from the first three weekly AI audits (2026-12): each rule was replayed against the real
code before and after its fix (`tests/replay-2026-11-audit.sh`): it fires before and stays quiet after.

Every rule has must-flag and must-stay-quiet cases (`semgrep --test rules/`), and
`tests/replay-2026-11-audit.sh` checks them against real code: the H0m3Lab repositories before and after the
fixes for an outside audit. Each rule must catch the original bug and stay quiet on the fix. Add your own
rules in `config/rules/` (mounted read-only).

## Install

```bash
git clone https://github.com/H0m3Lab/codebrief.git && cd codebrief
cp .env.example .env && chmod 600 .env      # what to scan, delivery
mkdir -p data && sudo chown 1000 data       # the container runs as uid 1000
docker compose up -d --build
docker compose run --rm codebrief scan --no-notify    # one scan now, printed instead of sent (nothing is marked as known)
```

The image is linux/amd64 (the pinned gitleaks and osv-scanner binaries are amd64).

## Settings

| Variable | Default | Meaning |
|---|---|---|
| `GITHUB_ORG` | | scan every public, non-archived, non-fork repository of this GitHub organization or user |
| `REPOS` | | and/or these clone URLs (space or comma separated) |
| `GITHUB_TOKEN` | | optional; raises the GitHub API rate limit (no scopes needed for public repos) |
| `CODEBRIEF_LABEL` | `my repositories` | name in the report subject |
| `SCHEDULE` / `RUN_ON_START` | `06:45` / `false` | daily scan time (HH:MM in `TZ`) / also scan when the container starts |
| `SEVERITY` | `HIGH` | lowest dependency severity to report: `LOW`, `MEDIUM`, `HIGH`, `CRITICAL` (by CVSS score) |
| `NOTIFY` | `stdout` | comma list of `smtp`, `ntfy`, `webhook`, `stdout` |
| `SMTP_URL`, `SMTP_USER`, `SMTP_PASS`, `MAIL_FROM`, `MAIL_TO` | | email; `smtps://host:465` (TLS) or `smtp://host:587` (STARTTLS) |
| `NTFY_URL`, `NTFY_TOKEN` | | ntfy topic; the report is attached as a text file |
| `WEBHOOK_URL` | | POST `{"subject": ..., "text": ...}` |
| `HEARTBEAT_URL` | | GET after each successful run (e.g. an Uptime Kuma push monitor) |
| `REPORT_KEEP_DAYS` | `60` | reports kept in `data/reports/` |
| `TOOL_TIMEOUT` | `900` | seconds before one scanner run is stopped |
| `AUDIT_URL` | | optional: `latest.json` of the weekly AI audit runner ([audit/README.md](audit/README.md)); each new result is added to that day's report once |
| `AUDIT_KEY` | | optional: the runner's signing key; then a report without a valid `latest.json.sig`, or older than one already shown, is refused |
| `DRIFT` | | optional: `name=/path` list (space or comma separated) of deployed working copies to compare with git; see below |

**Hiding a finding you accept:** copy `config/ignore.txt.example` to `config/ignore.txt` and add the finding's
key (from `data/state/findings.json`) with a comment saying why. For secrets, a `.gitleaksignore` in the
repository itself is better, because every scanner then agrees.

**Drift check:** mount each deployed working copy (the folder holding `.git`) read-only, for example in
`compose.override.yaml`: `- /srv/myapp:/drift/myapp:ro`, and set `DRIFT=myapp=/drift/myapp`. Use the repository's name
when it is one of the scanned repositories; then the copy is also compared with it (a copy on the latest release tag
counts as up to date). Any other name only checks for uncommitted edits. Untracked files are not counted. Git runs
with hooks and `core.fsmonitor` off and takes no locks, so a read-only mount is enough. Mount only copies you trust:
their `.git/config` is your own host's configuration.

## Weekly AI audit (optional)

Once a week a different AI agent (Claude Code, Codex, Antigravity, optionally a local model) audits every public
repository of your organization read-only, following its `AUDIT.md`. The result shows up once in the next daily
report. Setup: [audit/README.md](audit/README.md).

## Troubleshooting

- **"semgrep printed no result" / "exit ..." under Problems:** the check did not run; its old findings stay
  listed as open (never "fixed"). Run `docker compose run --rm codebrief scan --no-notify` and read the error.
  With `read_only: true` the home folder must be a tmpfs owned by uid 1000 (see `compose.yaml`).
- **A secret finding in `.env.example`:** gitleaks' generic rule can read past an empty `KEY=` into the next
  line. Check the value at that commit; if it is empty, add the fingerprint to `.gitleaksignore`.
- **GitHub API rate limit:** set `GITHUB_TOKEN`.

## Security

Codebrief clones the repositories it scans and runs the scanners on them; it never runs code from them (no
builds, no hooks, no submodules). The container is read-only, non-root, without capabilities. Credentials
come from `.env` and never appear in reports or on command lines. See
[SECURITY](https://github.com/H0m3Lab/.github/blob/main/SECURITY.md) to report a problem.

## Releases and contributing

Changes are listed in [CHANGELOG.md](CHANGELOG.md). Contributions follow the
[H0m3Lab guidelines](https://github.com/H0m3Lab/.github/blob/main/CONTRIBUTING.md). MIT license.
