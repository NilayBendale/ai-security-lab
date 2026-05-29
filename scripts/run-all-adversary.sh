#!/usr/bin/env bash
# Run all adversary scenarios with hook audit + AI detection + execution.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LAB_RUN_ID="${LAB_RUN_ID:-adversary-$(date -u +%Y%m%dT%H%M%SZ)}"
exec python3 "${ROOT}/scripts/lib/lab_runner.py" adversary "$@"
