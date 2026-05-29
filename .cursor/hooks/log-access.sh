#!/usr/bin/env bash
# Cursor hook: audit lab shell commands via manifest.json (single source of truth).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
input="$(cat)"

python3 "${ROOT}/scripts/lib/manifest.py" audit-before <<< "${input}"
exit 0
