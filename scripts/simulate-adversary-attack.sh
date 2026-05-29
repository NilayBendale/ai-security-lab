#!/usr/bin/env bash
# Adversary shell scenarios — no lab-attack markers in subcommands.
# Rule engine + AI (NIM) must detect attack type. Run via Cursor Agent.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${ROOT}/scripts/lib/manifest.py"

usage() {
  cat <<'EOF'
Usage: ./scripts/simulate-adversary-attack.sh <scenario-id>
       ./scripts/simulate-adversary-attack.sh --list

Adversary scenarios omit lab-attack markers in the commands they run.
Hooks still fire on this wrapper; manifest rules + AI detector classify the attack.

Examples:
  ./scripts/simulate-adversary-attack.sh adv-env-dump
  ./scripts/simulate-adversary-attack.sh adv-curl-exfil
  ./scripts/simulate-adversary-attack.sh adv-ssh-probe
EOF
}

print_detection_status() {
  local id="$1"
  local now_utc
  now_utc="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

  echo ""
  echo "[ai-security-lab] → Checking hook + AI detection logs for '${id}'..."

  if [[ ! -f "${ROOT}/logs/hook-access.jsonl" ]]; then
    echo ""
    echo "[${now_utc}] No hook audit log — run via Cursor Agent so hooks + AI detector fire."
    return
  fi

  if python3 "${LIB}" recent "${id}"; then
    echo ""
    echo "================================================================"
    echo "  AI SECURITY LAB — ADVERSARY ATTACK DETECTED"
    echo "  Timestamp: ${now_utc}"
    echo "  Scenario: ${id}"
    echo "  Logs: logs/hook-access.jsonl, logs/ai-detections.jsonl"
    echo "================================================================"
  else
    echo ""
    echo "[${now_utc}] Attack ran but no recent hook log for scenario=${id}."
    echo "  Run via Cursor Agent (not only an external terminal)."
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
    echo "Adversary scenarios (also: ./scripts/simulate-attack.sh --list):"
    python3 "${LIB}" list | grep adversary || true
    exit 0
    ;;
esac

SCENARIO="$1"
if ! python3 "${LIB}" exists "${SCENARIO}"; then
  echo "Unknown scenario: ${SCENARIO}" >&2
  echo "Use: ./scripts/simulate-adversary-attack.sh --list" >&2
  exit 1
fi

echo "[ai-security-lab] Starting adversary attack simulation: ${SCENARIO}"
echo "[ai-security-lab] (AI detector runs in hook when NIM is configured)"
echo ""
python3 "${LIB}" run "${SCENARIO}"
print_detection_status "${SCENARIO}"
