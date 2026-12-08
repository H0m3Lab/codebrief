#!/bin/bash
# Replay test for the rule pack: the H0m3Lab repos before and after the fixes for the 2026-11 outside audit.
# Before the fix each listed rule must fire; after the fix it must be quiet. Public repos and commits only.
#   tests/replay-2026-11-audit.sh [rules-dir]     (needs git, semgrep, python3; network to github.com)
set -u
RULES=$(cd "${1:-$(dirname "$0")/../rules}" && pwd)
W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
fail=0

# repo | commit before the fix | commit with the fix | rules that must fire before and be quiet after
CASES="
leanarr|4c30348|49c8251|py-write-route-before-auth py-token-compare-not-constant-time py-secret-in-fstring py-host-suffix-match
claude-gateway|9a1faa2|3bb7236|js-queue-without-catch js-child-gets-full-env
seenarr|5060ba8|f1f340e|js-queue-without-catch js-trust-proxy-everyone
stackbrief|c62d369|ac11c98|sh-secret-on-command-line
"

hits() {   # hits <dir> -> sorted unique rule ids (short form)
  (cd "$1" && semgrep scan --config "$RULES" --json --metrics=off --disable-version-check --quiet . 2>/dev/null) \
    | python3 -c 'import json,sys; print("\n".join(sorted({r["check_id"].rsplit(".",1)[-1] for r in json.load(sys.stdin)["results"]})))'
}

while IFS='|' read -r repo before after rules; do
  [ -n "$repo" ] || continue
  git clone -q "https://github.com/H0m3Lab/$repo.git" "$W/$repo" || { echo "FAIL clone $repo"; fail=1; continue; }
  git -C "$W/$repo" -c advice.detachedHead=false checkout -q "$before"; pre=$(hits "$W/$repo")
  git -C "$W/$repo" -c advice.detachedHead=false checkout -q "$after"; post=$(hits "$W/$repo")
  for r in $rules; do
    grep -qx "$r" <<<"$pre" && b=fires || { b=MISSED; fail=1; }
    grep -qx "$r" <<<"$post" && { a=STILL-FIRES; fail=1; } || a=quiet
    printf '%-15s %-38s before %-6s  after %s\n' "$repo" "$r" "$b" "$a"
  done
  extra=$(comm -13 <(tr ' ' '\n' <<<"$rules" | sort) <(sort <<<"$post") | paste -sd' ' -)
  [ -n "$extra" ] && echo "$repo: other rules firing after the fix (review): $extra"
done <<<"$CASES"
[ "$fail" = 0 ] && echo "REPLAY OK" || echo "REPLAY FAILED"
exit $fail
