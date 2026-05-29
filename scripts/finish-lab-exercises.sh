#!/usr/bin/env bash
# Run all lab exercises: validate, prompt attacks, adversary, report.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

echo "=== Exercise 0: Validate ==="
./scripts/validate-lab.sh || exit 1

echo ""
echo "=== Exercise 2: All prompt attacks ==="
./scripts/run-all-prompt-attacks.sh

echo ""
echo "=== Exercise 3: All adversary attacks ==="
./scripts/run-all-adversary.sh

echo ""
echo "=== Lab report ==="
./scripts/lab-report.sh

echo ""
echo "Done. See notes/2026-05-29-exercise-completion.md for filled results."
