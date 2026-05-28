#!/usr/bin/env bash
# Validate lab configuration before runs or demos (Foundation #6).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

usage() {
  cat <<'EOF'
Usage: ./scripts/validate-lab.sh [OPTIONS]

Checks manifests, hooks sync, NIM config, scripts, and baselines.

Options:
  --json     Machine-readable output
  -h, --help Show this help

Exit codes:
  0  All checks passed
  1  Passed with warnings (e.g. nim/.env missing)
  2  Failed — fix errors before running the lab
EOF
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --json)
    exec python3 "${ROOT}/scripts/lib/validate_lab.py" --json
    ;;
  *)
    exec python3 "${ROOT}/scripts/lib/validate_lab.py"
    ;;
esac
