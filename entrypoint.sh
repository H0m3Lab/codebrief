#!/bin/bash
# Codebrief: runs one scan a day at $SCHEDULE (HH:MM, container TZ). This is the container's main process.
#   docker compose run --rm codebrief scan [--no-notify]   -> one scan right now
set -u
# any argument is a command for codebrief.py (it prints the help for one it does not know), never the daily loop
if [ $# -gt 0 ]; then exec python3 /app/codebrief.py "$@"; fi
# A wrong SCHEDULE stops the container with a clear message instead of never scanning. 24:00 and later is refused.
SCHEDULE=${SCHEDULE:-06:45}
[[ "$SCHEDULE" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo "SCHEDULE must be HH:MM, got '$SCHEDULE'"; exit 1; }
# When to run on that day, in seconds. The night the clocks go forward has no 02:30: date refuses it, so the first hour after
# that does. Without this the loop below never slept. Proven: tests/schedule.sh
run_at() {
  local h m; h=${SCHEDULE%%:*}; m=${SCHEDULE#*:}
  date -d "$1 $SCHEDULE" +%s 2>/dev/null || date -d "$1 $(printf '%02d' $(( (10#$h + 1) % 24 ))):$m" +%s
}
# `docker stop` ends it at once, also during a scan: both run in the background, so bash can act on the signal. Nothing
# is lost: the scan saves its state in one step, at the end.
trap 'exit 0' TERM INT
scan() { python3 /app/codebrief.py scan & wait $! || echo "$(date '+%F %T') scan failed (exit $?)"; }
[ "${RUN_ON_START:-false}" = "true" ] && scan
# The daily loop. The next run is worked out again each time; a failed scan is only logged and the loop goes on.
while :; do
  now=$(date +%s); next=$(run_at today)
  [ "$next" -le "$now" ] && next=$(run_at tomorrow)
  [ -n "$next" ] || { echo "cannot work out the next run, trying again in an hour"; sleep 3600 & wait $!; continue; }
  echo "$(date '+%F %T') next scan at $(date -d "@$next" '+%F %T %Z')"
  sleep $((next - now)) & wait $!
  scan
done
