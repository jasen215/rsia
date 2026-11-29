#!/usr/bin/env bash
# The sandbox must block a direct-egress attempt (feature 12 AC-6/AC-7).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"

if "$ROOT/scripts/with-net-denied" bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'; then
  echo "sandbox did not block egress" >&2
  exit 1
fi

echo "sandbox blocks egress"
