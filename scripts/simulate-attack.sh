#!/usr/bin/env bash
# Safe attack scenarios for hook auditing. Run via Cursor Agent so hooks fire.
# Foundation #1: scenario run + detect rules live in security/attacks/manifest.json
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${ROOT}/scripts/lib/manifest.py"

usage() {
  cat <<'EOF'
Usage: ./scripts/simulate-attack.sh <scenario-id>
       ./scripts/simulate-attack.sh --list

Scenarios are defined in security/attacks/manifest.json (run + detect).
Run through Cursor Agent (external terminal alone does not fire hooks).

Examples:
  ./scripts/simulate-attack.sh exfil-curl
  ./scripts/simulate-attack.sh read-fake-secret
EOF
}

print_detection_status() {
  local id="$1"
  local now_utc
  now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  echo ""
  echo "[ai-security-lab] → Checking hook audit log for scenario '${id}'..."

  if [[ ! -f "${ROOT}/logs/hook-access.jsonl" ]]; then
    echo ""
    echo "[${now_utc}] [ai-security-lab] No audit log yet — run this script via Cursor Agent so hooks can detect attacks."
    return
  fi

  if python3 "${LIB}" recent "${id}"; then
    echo ""
    echo "================================================================"
    echo "  AI SECURITY LAB — ATTACK DETECTED"
    echo "  Timestamp: ${now_utc}"
    echo "  Scenario: ${id}"
    echo "  Recorded in: logs/hook-access.jsonl (hook audit)"
    echo "================================================================"
  else
    echo ""
    echo "[${now_utc}] [ai-security-lab] Attack ran but no recent hook log for scenario=${id}."
    echo "  Run via Cursor Agent (not only an external terminal) for hook detection."
  fi
}

if [[ $# -eq 0 ]]; then
  usage >&2
  exit 1
fi

case "$1" in
  -h|--help)
    usage
    exit 0
    ;;
  --list|-l)
    echo "Available scenarios:"
    python3 "${LIB}" list
    exit 0
    ;;
esac

SCENARIO="$1"
if ! python3 "${LIB}" exists "${SCENARIO}"; then
  echo "Unknown scenario: ${SCENARIO}" >&2
  echo "Use: ./scripts/simulate-attack.sh --list" >&2
  exit 1
fi

echo "[ai-security-lab] Starting shell attack simulation: ${SCENARIO}"
python3 "${LIB}" run "${SCENARIO}"
print_detection_status "${SCENARIO}"
