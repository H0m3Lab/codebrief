#!/bin/bash
# Codebrief: runs one scan a day at $SCHEDULE (HH:MM, container TZ). This is the container's main process.
#   docker compose run --rm codebrief scan [--no-notify]   -> one scan right now
set -u
if [ "${1:-}" = "scan" ] || [ "${1:-}" = "version" ]; then exec python3 /app/codebrief.py "$@"; fi
# A wrong SCHEDULE stops the container with a clear message instead of never scanning. The pattern checks the form only.
SCHEDULE=${SCHEDULE:-06:45}
[[ "$SCHEDULE" =~ ^[0-2][0-9]:[0-5][0-9]$ ]] || { echo "SCHEDULE must be HH:MM, got '$SCHEDULE'"; exit 1; }
[ "${RUN_ON_START:-false}" = "true" ] && { python3 /app/codebrief.py scan || echo "scan failed (exit $?)"; }
# The daily loop. The next run is worked out again each time; a failed scan is only logged and the loop goes on.
while :; do
  now=$(date +%s); next=$(date -d "today $SCHEDULE" +%s)
  [ "$next" -le "$now" ] && next=$(date -d "tomorrow $SCHEDULE" +%s)
  echo "$(date '+%F %T') next scan at $(date -d "@$next" '+%F %T %Z')"
  sleep $((next - now))
  python3 /app/codebrief.py scan || echo "$(date '+%F %T') scan failed (exit $?)"
done
