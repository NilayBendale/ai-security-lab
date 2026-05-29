#!/usr/bin/env bash
# Run all adversary shell scenarios (rules + optional hook audit).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
LIB="${ROOT}/scripts/lib/manifest.py"
SCRIPT="${ROOT}/scripts/simulate-adversary-attack.sh"
RUN_ID="adversary-$(date -u +%Y%m%dT%H%M%SZ)"
export LAB_RUN_ID="${RUN_ID}"

echo "[ai-security-lab] run-all-adversary LAB_RUN_ID=${RUN_ID}"
echo ""

python3 - "${ROOT}" "${LIB}" "${SCRIPT}" <<'PY'
import json, subprocess, sys
from pathlib import Path

root = Path(sys.argv[1])
lib = Path(sys.argv[2])
script = Path(sys.argv[3])

ids = []
r = subprocess.run([sys.executable, str(lib), "list"], capture_output=True, text=True, cwd=root)
for line in r.stdout.splitlines():
    if "adversary" in line:
        ids.append(line.split()[0])

print(f"{'Scenario':<22} {'Run':<6} {'Hook recent'}")
print("-" * 40)
for aid in ids:
    run = subprocess.run([str(script), aid], cwd=root, capture_output=True, text=True)
    ok = run.returncode == 0
    recent = subprocess.run([sys.executable, str(lib), "recent", aid], cwd=root).returncode == 0
    print(f"{aid:<22} {'ok' if ok else 'FAIL':<6} {'yes' if recent else 'no'}")

print("-" * 40)
print(f"Ran {len(ids)} adversary scenarios. Logs: logs/hook-access.jsonl, logs/ai-detections.jsonl")
PY
