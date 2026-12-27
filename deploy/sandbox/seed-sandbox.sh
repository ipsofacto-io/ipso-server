#!/usr/bin/env bash
# Idempotent seed of the control-plane sandbox. Uses the public API only.
set -euo pipefail
root="$(cd "$(dirname "$0")/../.." && pwd)"
cd "$root"
exec python3 "$root/deploy/sandbox/seed-sandbox.py" "$@"
