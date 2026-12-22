#!/bin/bash
# Codebrief: runs one scan a day at $SCHEDULE (HH:MM, container TZ). This is the container's main process.
#   docker compose run --rm codebrief scan [--no-notify]   -> one scan right now
set -u
if [ "${1:-}" = "scan" ] || [ "${1:-}" = "version" ]; then exec python3 /app/codebrief.py "$@"; fi
# A wrong SCHEDULE stops the container with a clear message instead of never scanning. 24:00 and later is refused.
SCHEDULE=${SCHEDULE:-06:45}
[[ "$SCHEDULE" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || { echo "SCHEDULE must be HH:MM, got '$SCHEDULE'"; exit 1; }
# `docker stop` ends it at once, also during a scan: both run in the background, so bash can act on the signal. Nothing
# is lost: the scan saves its state in one step, at the end.
trap 'exit 0' TERM INT
scan() { python3 /app/codebrief.py scan & wait $! || echo "$(date '+%F %T') scan failed (exit $?)"; }
[ "${RUN_ON_START:-false}" = "true" ] && scan
# The daily loop. The next run is worked out again each time; a failed scan is only logged and the loop goes on.
while :; do
  now=$(date +%s); next=$(date -d "today $SCHEDULE" +%s)
  [ "$next" -le "$now" ] && next=$(date -d "tomorrow $SCHEDULE" +%s)
  echo "$(date '+%F %T') next scan at $(date -d "@$next" '+%F %T %Z')"
  sleep $((next - now)) & wait $!
  scan
done
