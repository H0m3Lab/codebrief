#!/bin/bash
# Test cases for shell.yml (semgrep --test). Not real code.

# ruleid: sh-secret-on-command-line
curl -sS --ssl-reqd --url "$SMTP_URL" --user "$SMTP_USER:$SMTP_PASS" --upload-file mail

# ruleid: sh-secret-on-command-line
curl -sS -H "Authorization: Bearer $GATEWAY_KEY" -d @req.json "$URL/ask"

# ruleid: sh-secret-on-command-line, sh-capability-url-on-command-line
curl -sS ${NTFY_TOKEN:+-H "Authorization: Bearer $NTFY_TOKEN"} -T msg "$NTFY_URL"

# ruleid: sh-secret-on-command-line
curl -s -H "X-Api-Key: $SONARR_API_KEY" "$SONARR/api/v3/series"

# ok: sh-secret-on-command-line
printf 'header = "Authorization: Bearer %s"\n' "$GATEWAY_KEY" | curl -sS -K - -d @req.json "$URL/ask"

# ok: sh-secret-on-command-line
curl -sS -H 'Content-Type: application/json' "$URL/health"

# ---- 2026-12 weekly AI audit rules
# ruleid: sh-capability-url-on-command-line
curl -sS -o /dev/null -K - -T "$WORK/msg" "$NTFY_URL" || echo failed
# ruleid: sh-capability-url-on-command-line
curl -fsS -m 10 "$HEARTBEAT_URL"
# ok: sh-capability-url-on-command-line
if cfg=$(cfg_url "${HEARTBEAT_URL:-}" HEARTBEAT_URL); then printf '%s\n' "$cfg" | curl -fsS -K -; fi
# ok: sh-capability-url-on-command-line
[ -n "${WEBHOOK_URL:-}" ] && echo set

case $host in
  # ruleid: sh-loopback-glob
  localhost|127.*|::1) echo loopback ;;
esac
# ok: sh-loopback-glob
[[ "$host" =~ ^127(\.[0-9]{1,3}){3}$ ]] && echo loopback
