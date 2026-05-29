#!/usr/bin/env bash
# Preflight: validate lab config (+ optional smoke test).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 "${ROOT}/scripts/lib/lab_runner.py" setup "$@"
