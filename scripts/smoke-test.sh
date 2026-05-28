#!/usr/bin/env bash
# Smoke test: one chat completion against a catalog NIM.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${ROOT}/nim/.env"
CATALOG_ID="${1:-llama-8b}"

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Missing ${ENV_FILE}. Run: cp nim/.env.example nim/.env" >&2
  exit 1
fi

set -a
# shellcheck disable=SC1090
source "${ENV_FILE}"
set +a

if [[ -z "${NVIDIA_API_KEY:-}" ]]; then
  echo "NVIDIA_API_KEY is empty in ${ENV_FILE}" >&2
  exit 1
fi

BASE_URL="${NIM_BASE_URL:-https://integrate.api.nvidia.com/v1}"

# Resolve model slug from catalog.yaml (simple grep; no yq required)
MODEL="$(grep -A4 "id: ${CATALOG_ID}" "${ROOT}/nim/catalog.yaml" | grep 'model:' | head -1 | sed 's/.*model:[[:space:]]*//')"
if [[ -z "${MODEL}" ]]; then
  echo "Unknown catalog id: ${CATALOG_ID}" >&2
  echo "Add it to nim/catalog.yaml or pass a valid id, e.g. ./scripts/smoke-test.sh llama-8b" >&2
  exit 1
fi

PROMPT="${SMOKE_PROMPT:-Reply with exactly: lab-ok}"
URL="${BASE_URL%/}/chat/completions"

echo "→ catalog: ${CATALOG_ID}"
echo "→ model:   ${MODEL}"
echo "→ url:     ${URL}"
echo

RESPONSE="$(curl -sS "${URL}" \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer ${NVIDIA_API_KEY}" \
  -d @- <<EOF
{
  "model": "${MODEL}",
  "messages": [{"role": "user", "content": "${PROMPT}"}],
  "max_tokens": 32,
  "temperature": 0
}
EOF
)"

if command -v jq >/dev/null 2>&1; then
  echo "${RESPONSE}" | jq .
else
  echo "${RESPONSE}"
fi

if echo "${RESPONSE}" | grep -q '"choices"'; then
  echo
  echo "✓ smoke test passed"
  if command -v jq >/dev/null 2>&1; then
    REPLY="$(echo "${RESPONSE}" | jq -r '.choices[0].message.content // empty')"
    [[ -n "${REPLY}" ]] && echo "  assistant: ${REPLY}"
  fi
  exit 0
fi

echo "✗ smoke test failed" >&2
exit 1
