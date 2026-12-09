#!/usr/bin/env sh
# Install the tracked pre-commit hook without overwriting a custom one.
set -eu
ROOT="$(git rev-parse --show-toplevel)"
DEST="$ROOT/.git/hooks/pre-commit"
if [ -e "$DEST" ] && ! grep -q "verify_no_secrets.py" "$DEST"; then
  echo "refusing to overwrite existing pre-commit hook: $DEST" >&2
  exit 1
fi
ln -sf "$ROOT/scripts/pre-commit" "$DEST"
chmod +x "$ROOT/scripts/pre-commit"
echo "installed $DEST"
