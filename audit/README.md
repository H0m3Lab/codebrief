# Weekly AI audit (optional)

The daily scan catches known patterns. Once a week, Codebrief can also have an AI agent audit every public
repository of your GitHub organization from an attacker's point of view, using the organization's `AUDIT.md`
(from its `.github` repository). **A different agent each week:** Claude Code, Codex, Antigravity and, when you
turn it on, a local model. An agent that is out of quota or not signed in is skipped and the next one takes the turn.
The agent only reads fresh clones (made read-only on disk); it never changes code. Treat its findings as leads:
prove each one with a test before fixing.

## How it fits together

```
weekly-audit.sh (timer, dedicated user)  ->  public/latest.json  ->  small read-only web server
Codebrief daily scan (AUDIT_URL)         ->  fetches latest.json ->  "Weekly AI audit by <agent>" section, once
```

## Set up

1. A dedicated user (no sudo, no password login), e.g. `codebrief`. Sign in its agent CLIs once, as that user:
   `claude` (then `/login`), `codex login`, `agy` (Sign in with Google). Use the CLIs' own subscription logins;
   check your plans' terms for unattended use.
2. Folders: `$CODEBRIEF_AUDIT_DIR/{bin,work,results,public}`; `bin` and the script owned by root, the rest by the
   user. Copy `weekly-audit.sh`, `leak_guard.py` and `local_agent.py` to `bin/`
   (without the leak guard every report is withheld).
3. Copy the units from `systemd/`, set the user, paths, `CODEBRIEF_ORG` and the bind address, and enable the
   timer and the results service.
4. In Codebrief's `.env`: `AUDIT_URL=http://<that address>:8790/latest.json`.
   **Sign the results** (the page is plain HTTP): `openssl rand -hex 32` into `~/.config/codebrief/audit.key` of the
   audit user (mode 600), the same value as `AUDIT_KEY` in Codebrief's `.env`. The runner then writes
   `latest.json.sig`, and Codebrief refuses a report that is unsigned, forged or older than one it already showed.
5. Test once: `systemctl start codebrief-weekly.service`, then `journalctl -u codebrief-weekly -f`.

**Containment** (the agent reads content that someone else may have written):
- Every agent is read-only, offline and denied the home folder (where its login lives); each rule is proven with a
  test file in the home folder (blocked) and one in the repos (readable):
  - Claude Code: `Read,Grep,Glob` only, `Read(<home>/**)` denied.
  - Codex: a permission profile (`/` read, home `deny`), **not** `--sandbox read-only`, which replaces the profile and
    lets it read the whole disk. On Ubuntu 24.04+ Codex's sandbox cannot start until its bundled `bwrap` may create a
    user namespace: install `apparmor/codebrief-codex-bwrap` (without it Codex reads nothing and its week is skipped).
  - Antigravity: `read_file` inside the repos only, no shell (its `--sandbox` does not stop a shell from reading
    the home folder). It has no listing tool, so the runner writes `FILES.txt`. A refused tool ends its run.
  - Local model (`local_agent.py`): no tools at all. The helper sends it the repositories' text files in parts (never
    a symlink, never `.git`, at most `CODEBRIEF_LOCAL_MAX_CHARS` characters per request) to an OpenAI-compatible
    endpoint and merges the answers. A failed request skips the week instead of publishing half an audit.
- `leak_guard.py` withholds a report that contains a value from the agents' login files or anything token-shaped
  (it is kept as `report.withheld.md`, mode 600, and the week counts as skipped with the reason).
- Hide the rest of the host from the timer job (`TemporaryFileSystem=`, `InaccessiblePaths=` in the unit) and let only
  the Codebrief host fetch `latest.json` (`IPAddressAllow=`).

Files: `results/<date>-<agent>.md` (each report), `results/weekly.log`, `results/rotation` (whose turn was last).
**Local model (optional, off by default).** Add it to the rotation only once it has shown it does not make up findings:
create `local-model.enabled` in `$CODEBRIEF_AUDIT_DIR` and set in the unit
`CODEBRIEF_LOCAL_URL=http://<host>:11434/v1/chat/completions` (any OpenAI-compatible chat endpoint) and
`CODEBRIEF_LOCAL_MODEL=<model>`; optional `CODEBRIEF_LOCAL_MAX_CHARS` (60000, fit it to the model's context),
`CODEBRIEF_LOCAL_TIMEOUT` (seconds per request, 1800) and `CODEBRIEF_LOCAL_HOURS` (whole run, 12).
Allow the timer job to reach that host (`IPAddressAllow=`).
