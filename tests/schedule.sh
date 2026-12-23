#!/bin/bash
# The time of the next run, on the two nights a year the clocks change. Needs GNU date and the time zone files:
#   docker run --rm -v "$PWD:/m:ro" debian:stable-slim bash /m/tests/schedule.sh
set -u
E=$(cd "$(dirname "$0")/.." && pwd)/entrypoint.sh
[ -e /usr/share/zoneinfo/America/New_York ] || { echo "time zone files are missing"; exit 1; }
eval "$(sed -n '/^run_at() {/,/^}/p' "$E")"
export TZ=America/New_York; fail=0
check() { # <SCHEDULE> <day> <expected>
  # shellcheck disable=SC2034  # read by run_at
  SCHEDULE=$1; got=$(date -d "@$(run_at "$2")" '+%F %H:%M %Z')
  if [ "$got" = "$3" ]; then echo "ok   $1 on $2: $got"; else echo "FAIL $1 on $2: $got, expected $3"; fail=1; fi
}
check 02:30 2027-03-14 "2027-03-14 03:30 EDT"   # that night has no 02:30
check 02:00 2027-03-14 "2027-03-14 03:00 EDT"
check 06:45 2027-03-14 "2027-03-14 06:45 EDT"
check 02:30 2027-03-15 "2027-03-15 02:30 EDT"
check 08:09 2026-12-23 "2026-12-23 08:09 EST"   # 08 and 09 are no octal numbers
exit $fail
