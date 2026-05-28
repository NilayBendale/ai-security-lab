#!/usr/bin/env bash
# Check NVIDIA NIM configuration for the AI lab phase.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${ROOT}/scripts/lib/nim_client.py"

echo "NIM configuration:"
python3 "${LIB}" status
STATUS=$?

echo ""
echo "Catalog models:"
grep -E '^\s+- id:|^\s+model:' "${ROOT}/nim/catalog.yaml" | paste - - 2>/dev/null || cat "${ROOT}/nim/catalog.yaml"

echo ""
echo "Prompt attacks:"
python3 "${LIB}" list

exit "${STATUS}"
