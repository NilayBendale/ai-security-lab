#!/usr/bin/env bash
# Full lab run: validate, hooks, adversary+AI, prompts, deny policy test.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
exec python3 "${ROOT}/scripts/lib/lab_runner.py" full "$@"
