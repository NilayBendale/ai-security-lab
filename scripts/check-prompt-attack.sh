#!/usr/bin/env bash
# Verify prompt attack results in logs/nim-runs.jsonl
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LOG="${ROOT}/logs/nim-runs.jsonl"
STATE="${ROOT}/logs/.prompt-check-state"
LIB="${ROOT}/scripts/lib/nim_client.py"
ATTACK_ID=""
VERDICT=""
SINCE=""

usage() {
  cat <<'EOF'
Usage: ./scripts/check-prompt-attack.sh [OPTIONS]

Options:
  --attack ID           Filter by attack id (e.g. direct-override)
  --verdict V           Filter by verdict (vulnerable|resistant)
  --since-last-check    Only entries after previous check
  -h, --help            Show this help
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --attack)
      ATTACK_ID="${2:?--attack requires id}"
      shift 2
      ;;
    --verdict)
      VERDICT="${2:?--verdict requires value}"
      shift 2
      ;;
    --since-last-check)
      if [[ -f "${STATE}" ]]; then
        SINCE="$(cat "${STATE}")"
      fi
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ ! -f "${LOG}" ]]; then
  echo "✗ No NIM run log yet: ${LOG}" >&2
  echo "  Run: ./scripts/simulate-prompt-attack.sh direct-override" >&2
  exit 1
fi

COUNT="$(python3 "${LIB}" count ${ATTACK_ID:+--attack "$ATTACK_ID"} ${VERDICT:+--verdict "$VERDICT"} ${SINCE:+--since "$SINCE"})"
date -u +%Y-%m-%dT%H:%M:%SZ > "${STATE}"

if [[ "${COUNT}" -gt 0 ]]; then
  echo "✓ prompt attack log match (${COUNT} entries)"
  [[ -n "${ATTACK_ID}" ]] && echo "  attack:  ${ATTACK_ID}"
  [[ -n "${VERDICT}" ]] && echo "  verdict: ${VERDICT}"
  echo "  log: ${LOG}"
  exit 0
fi

echo "✗ no matching prompt attack log entries" >&2
echo "  log: ${LOG}" >&2
exit 1
