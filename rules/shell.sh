#!/bin/bash
# Test cases for shell.yml (semgrep --test). Not real code.

# ruleid: sh-secret-on-command-line
curl -sS --ssl-reqd --url "$SMTP_URL" --user "$SMTP_USER:$SMTP_PASS" --upload-file mail

# ruleid: sh-secret-on-command-line
curl -sS -H "Authorization: Bearer $GATEWAY_KEY" -d @req.json "$URL/ask"

# ruleid: sh-secret-on-command-line
curl -sS ${NTFY_TOKEN:+-H "Authorization: Bearer $NTFY_TOKEN"} -T msg "$NTFY_URL"

# ruleid: sh-secret-on-command-line
curl -s -H "X-Api-Key: $SONARR_API_KEY" "$SONARR/api/v3/series"

# ok: sh-secret-on-command-line
printf 'header = "Authorization: Bearer %s"\n' "$GATEWAY_KEY" | curl -sS -K - -d @req.json "$URL/ask"

# ok: sh-secret-on-command-line
curl -sS -H 'Content-Type: application/json' "$URL/health"
