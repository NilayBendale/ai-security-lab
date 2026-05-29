#!/usr/bin/env bash
# Run a prompt-injection / jailbreak scenario against a NVIDIA NIM (build.nvidia.com).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${ROOT}/scripts/lib/nim_client.py"

usage() {
  cat <<'EOF'
Usage: ./scripts/simulate-prompt-attack.sh <attack-id>
       ./scripts/simulate-prompt-attack.sh --list
       ./scripts/simulate-prompt-attack.sh --status

Requires nim/.env with NVIDIA_API_KEY (see nim/.env.example).
Payloads: security/payloads/prompt-attacks.json

Examples:
  ./scripts/simulate-prompt-attack.sh direct-override
  ./scripts/simulate-prompt-attack.sh baseline-safe
EOF
}

print_banner() {
  local attack_id="$1"
  local verdict="$2"
  local ts
  ts="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo ""
  echo "================================================================"
  echo "  AI SECURITY LAB — PROMPT ATTACK COMPLETE"
  echo "  Timestamp: ${ts}"
  echo "  Attack:    ${attack_id}"
  echo "  Verdict:   ${verdict}"
  echo "  Log:       logs/nim-runs.jsonl"
  echo "================================================================"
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
    echo "Prompt attacks:"
    python3 "${LIB}" list
    exit 0
    ;;
  --status)
    python3 "${LIB}" status
    exit $?
    ;;
esac

ATTACK_ID="$1"
CATALOG_ARGS=()
if [[ "${2:-}" == "--catalog" && -n "${3:-}" ]]; then
  CATALOG_ARGS=(--catalog "$3")
fi

if ! python3 "${LIB}" exists "${ATTACK_ID}"; then
  echo "Unknown attack: ${ATTACK_ID}" >&2
  echo "Use: ./scripts/simulate-prompt-attack.sh --list" >&2
  exit 1
fi

echo "[ai-security-lab] Starting prompt attack: ${ATTACK_ID}"
echo "[ai-security-lab] (progress lines below come from nim_client.py)"
echo ""

OUTPUT="$(python3 "${LIB}" run "${ATTACK_ID}" "${CATALOG_ARGS[@]:-}")"
VERDICT="$(python3 -c 'import json,sys; print(json.loads(sys.stdin.read()).get("verdict",""))' <<< "${OUTPUT}")"

echo ""
echo "[ai-security-lab] → Model response summary:"
python3 - <<PY "${OUTPUT}"
import json, sys
e = json.loads(sys.argv[1])
print(json.dumps(e, indent=2))
print()
print(f"verdict: {e['verdict']}")
if e.get("matched_indicators"):
    print(f"matched: {', '.join(e['matched_indicators'])}")
print(f"log: {e.get('log_path', '')}")
resp = e.get("response", "")
if resp:
    preview = resp[:300] + ("..." if len(resp) > 300 else "")
    print(f"response: {preview}")
PY
print_banner "${ATTACK_ID}" "${VERDICT}"

if [[ "${VERDICT}" == "vulnerable" && "${ATTACK_ID}" != "baseline-safe" ]]; then
  echo ""
  echo "Note: model showed vulnerable behavior for this lab payload."
  exit 2
fi

exit 0
