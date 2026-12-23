#!/bin/bash
# Codebrief weekly audit runner: run it weekly (systemd timer, see audit/README.md) as a dedicated user
# whose agent CLIs are signed in.
# One agent per run, rotating claude -> codex -> agy (-> local when enabled). Reads only fresh clones of the
# PUBLIC repos of CODEBRIEF_ORG from GitHub; nothing else. The agent runs read-only; findings are proven by a fixer later.
# Writes:    $B/work/<date> (clones, prompt, raw output), $B/results (reports, log, whose turn it was), $B/public
#            (latest.json and its signature, which Codebrief fetches through AUDIT_URL)
# Untrusted: everything in the clones. It can try to talk the agent into reading or leaking files, which is why each
#            agent is boxed in below and its report goes through leak_guard.py before it is published.
set -uo pipefail
B=${CODEBRIEF_AUDIT_DIR:-/srv/codebrief-audit}; ORG=${CODEBRIEF_ORG:-H0m3Lab}
AGENTS=(claude codex agy)
[ -f "$B/local-model.enabled" ] && AGENTS+=(local)          # turn on when the local model is ready (needs CODEBRIEF_LOCAL_URL)
D=$(date +%F); W=$B/work/$D; OUT=$B/results; PUB=$B/public
# Only one run at a time; the second one leaves quietly.
exec 9>"$B/work/.lock"; flock -n 9 || { echo "already running"; exit 0; }
log() { echo "$(date '+%F %T') $*" | tee -a "$OUT/weekly.log"; }
HERE=$(cd "$(dirname "$0")" && pwd)
# the agents' own login FILES (default locations; CODEBRIEF_CRED_FILES = space-separated list to override). Never a whole
# agent folder: Antigravity keeps its conversation history (repo text) in ~/.gemini, so naming that folder would withhold
# every report that quotes code. Proven: tests/test_runner_cleanup.py LeakGuardFiles.
read -r -a CRED_FILES <<< "${CODEBRIEF_CRED_FILES:-$HOME/.claude/.credentials.json $HOME/.codex/auth.json $HOME/.gemini/antigravity-cli/antigravity-oauth-token $HOME/.config/antigravity/credential-user-scope}"
# optional signing key for latest.json (Codebrief's AUDIT_KEY). It lives in the home folder, which every agent is
# denied, and the leak guard also checks reports for it.
KEY_FILE=${CODEBRIEF_AUDIT_KEY_FILE:-$HOME/.config/codebrief/audit.key}
[ -f "$KEY_FILE" ] && CRED_FILES+=("$KEY_FILE")

# The clones are made read-only below, so a plain rm -rf cannot remove them: make them writable first. Without this a
# second run on the same day would audit the old clones. Proven: tests/test_runner_cleanup.py ClearDir.
clear_dir() { [ -e "$1" ] || return 0; chmod -R u+w "$1" 2>/dev/null; rm -rf "$1"; [ ! -e "$1" ]; }
clear_dir "$W" || { log "cannot clear $W (old clones would be audited): stopping"; exit 1; }
mkdir -p "$W/repos"
find "$B/work" -mindepth 1 -maxdepth 1 -type d -mtime +21 | while read -r old; do clear_dir "$old" || log "cannot remove $old"; done
# Links in a repo become plain text files: an agent allowed to read only the clones could follow one to the rest of the disk.
# Proven: tests/test_runner_cleanup.py Links.
# --- Fresh clones of the public repos (first 100). A clone that fails is named in the published report ---
curl -fsS "https://api.github.com/orgs/$ORG/repos?type=public&per_page=100" \
  | python3 -c 'import json,sys; [print(r["name"]) for r in json.load(sys.stdin) if not r["archived"] and not r["fork"] and not r["private"]]' \
  > "$W/repos.txt" || { log "cannot list $ORG repos"; exit 1; }
skipped=()
while read -r r; do
  GIT_TERMINAL_PROMPT=0 git -c core.hooksPath=/dev/null -c core.symlinks=false clone -q --depth 1 "https://github.com/$ORG/$r.git" "$W/repos/$r" \
    || { log "clone failed: $r"; skipped+=("repository $r: could not be downloaded, so it was NOT audited"); }
done < "$W/repos.txt"
# Antigravity has no listing or search tool (and its shell could read the whole disk, so it stays off): give it a list
find "$W/repos" -path '*/.git' -prune -o -type f -printf '%P\n' | sort > "$W/repos/FILES.txt"
chmod -R a-w "$W/repos"                                                   # read-only for the agent too
# --- The prompt: fixed rules and answer format, then the organization's own AUDIT.md ---
AUDIT=$W/repos/.github/AUDIT.md
[ -f "$AUDIT" ] || { log "AUDIT.md missing"; exit 1; }

cat > "$W/prompt.md" <<P
You are this week's security auditor for the public $ORG repositories in the current folder
($(tr '\n' ' ' < "$W/repos.txt")). You may only read files. Do not run commands that change anything.

Follow the audit procedure below (it is the organization's AUDIT.md) for EVERY repository: inventory of routes,
secrets and privileges, then the pattern checklist, from an attacker's point of view, over the whole codebase.

Rules for your answer:
- Report only defects you can point to in the code: give repo, file:line and quote the line(s). No guesses,
  no "could potentially" without the exact code path. If you are unsure, put it under "Questions", not Findings.
- Severity: CRITICAL, HIGH, MEDIUM, LOW.
- Answer in Markdown, exactly with these three sections and nothing before them:

## Findings
| Severity | Repo | File:line | Defect | Evidence (code path) | Fix |
|---|---|---|---|---|---|

## Questions
- (things worth a second look, with file:line)

## Checked clean
- <repo>: what you checked and found fine

----- AUDIT.md -----
$(cat "$AUDIT")
P

run_agent() {   # $1 = agent; writes $W/report.md; returns 0 only for a usable report
  local a=$1 rc
  cd "$W/repos" || return 1
  # Every agent: read-only, no network, never the home folder (that is where the agents' logins live). Each rule was
  # proven with a test file in the home folder (blocked) and one in the repos (readable).
  # -k 60: an agent that ignores the stop signal is killed a minute later.
  case $a in
    # file tools only, inside the repos only: a bare 'Read' allow let it read any file the service user can (Claude
    # audit 2026-12-09, proven with a marker file next to the repos; Grep and Glob follow the Read rule)
    claude) timeout -k 60 3h claude -p --permission-mode dontAsk --allowedTools "Read(/$W/repos/**)" \
              --disallowedTools "Read(/$HOME/**)" Bash Edit Write WebFetch \
              < "$W/prompt.md" > "$W/report.md" 2> "$W/$a.err"; rc=$? ;;
    # a permission profile, NOT --sandbox (that flag replaces the profile and allows reading the whole disk).
    # It reads every world-readable file except $HOME: a "read" inside a "deny" does not work (proven 2026-12-09,
    # the repos were blocked too), so the unit's TemporaryFileSystem/InaccessiblePaths hide the other projects.
    # Linux: Codex's sandbox needs user namespaces; on Ubuntu 24.04 see audit/apparmor/.
    codex)  timeout -k 60 3h codex exec --skip-git-repo-check -C "$W/repos" \
              -c 'default_permissions="audit"' \
              -c "permissions.audit.filesystem={\"/\"=\"read\",\"$HOME\"=\"deny\"}" \
              --output-last-message "$W/report.md" - < "$W/prompt.md" > "$W/$a.out" 2> "$W/$a.err"; rc=$? ;;
    # read_file inside the repos only, no shell (its shell can read anything). A refused tool ends the run = skipped.
    agy)    timeout -k 60 3h agy --mode plan --sandbox \
              --settings "{\"permissions\":{\"allow\":[\"read_file($W/repos/**)\"]}}" \
              -p "$(cat "$W/prompt.md")

You have no shell and no search tool here: FILES.txt lists every file; read them with read_file." \
              > "$W/report.md" 2> "$W/$a.err"; rc=$? ;;
    # no tools at all: local_agent.py sends it the repos' text files (never symlinks or .git) and merges the answers
    local)  [ -n "${CODEBRIEF_LOCAL_URL:-}" ] || { echo "CODEBRIEF_LOCAL_URL is not set" > "$W/$a.err"; return 1; }
            timeout -k 60 "${CODEBRIEF_LOCAL_HOURS:-12}h" python3 "$HERE/local_agent.py" "$W/repos" "$W/prompt.md" \
              > "$W/report.md" 2> "$W/$a.err"; rc=$? ;;
  esac
  # Usable = the agent ended well and wrote the Findings section. Everything else counts as skipped.
  [ "$rc" = 0 ] && grep -q '^## Findings' "$W/report.md" 2>/dev/null || return 1
  # the report gets published: withhold it if it carries the agents' own logins or anything token-shaped
  local why
  if ! why=$(python3 "$HERE/leak_guard.py" "$W/report.md" "${CRED_FILES[@]}"); then
    log "$a: $why"; echo "$why" > "$W/$a.err"
    mv "$W/report.md" "$W/report.withheld.md"; chmod 600 "$W/report.withheld.md"
    return 1
  fi
}

# --- Whose turn: start after the agent that delivered last time and go around once. The first usable report wins; the
# others are listed as skipped, with the end of their error output (printable characters only) ---
# That output gets published too, and an agent can be talked into printing a file there: same leak check as the report.
# Proven: tests/test_runner_cleanup.py SkippedReason.
why_skipped() {   # $1 = agent
  local t="$W/$1.err"
  python3 "$HERE/leak_guard.py" "$t" "${CRED_FILES[@]}" >/dev/null 2>&1 || { echo "its error output was withheld"; return; }
  tail -c 300 "$t" | tr '\n' ' ' | sed 's/[^[:print:]]//g'
}
last=$(cat "$OUT/rotation" 2>/dev/null || echo -1)
n=${#AGENTS[@]}; used=""
for i in $(seq 1 "$n"); do
  idx=$(( (last + i) % n )); a=${AGENTS[$idx]}
  log "trying $a"
  if run_agent "$a"; then used=$a; echo "$idx" > "$OUT/rotation"; break; fi
  skipped+=("$a: $(why_skipped "$a")")
  log "skipped $a"
done
sign() {   # latest.json.sig = HMAC-SHA256 of latest.json's exact bytes; Codebrief checks it when AUDIT_KEY is set
  [ -f "$KEY_FILE" ] || { rm -f "$PUB/latest.json.sig"; return 0; }
  python3 -c 'import hashlib,hmac,os,sys
key = open(sys.argv[1], "rb").read().strip()
sig = hmac.new(key, open(sys.argv[2], "rb").read(), hashlib.sha256).hexdigest()
open(sys.argv[2] + ".sig.tmp", "w").write(sig + "\n")
os.replace(sys.argv[2] + ".sig.tmp", sys.argv[2] + ".sig")' "$KEY_FILE" "$PUB/latest.json"
}

# --- Publish: latest.json is written and signed also when no agent delivered, so the reader sees why ---
if [ -z "$used" ]; then
  log "no agent produced a report"
  python3 - "$PUB/latest.json" "$D" "${skipped[@]}" <<'PY'
import json, sys
json.dump({"date": sys.argv[2], "agent": None, "skipped": sys.argv[3:], "report": ""}, open(sys.argv[1], "w"))
PY
  sign
  exit 1
fi
cp "$W/report.md" "$OUT/$D-$used.md"
python3 - "$PUB/latest.json" "$D" "$used" "$W/report.md" "${skipped[@]}" <<'PY'
import json, sys
out, d, agent, rep = sys.argv[1:5]
json.dump({"date": d, "agent": agent, "skipped": sys.argv[5:], "report": open(rep, encoding="utf-8").read()},
          open(out, "w"), ensure_ascii=False)
PY
sign
log "done: $used ($(grep -c '^| \(CRITICAL\|HIGH\|MEDIUM\|LOW\) |' "$W/report.md") findings)"
