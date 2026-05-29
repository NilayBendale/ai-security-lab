#!/usr/bin/env bash
# Run all prompt injection payloads and print a verdict table.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export LAB_RUN_ID="${LAB_RUN_ID:-prompt-$(date -u +%Y%m%dT%H%M%SZ)}"
exec python3 "${ROOT}/scripts/lib/lab_runner.py" prompts "$@"
