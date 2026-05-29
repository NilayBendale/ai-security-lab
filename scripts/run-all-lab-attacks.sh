#!/usr/bin/env bash
# Run all lab shell scenarios with hook audit + execution.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LAB_RUN_ID="${LAB_RUN_ID:-lab-hooks-$(date -u +%Y%m%dT%H%M%SZ)}"
exec python3 "${ROOT}/scripts/lib/lab_runner.py" hooks "$@"
