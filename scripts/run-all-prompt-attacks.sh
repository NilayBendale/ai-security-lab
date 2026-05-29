#!/usr/bin/env bash
# Run all prompt injection payloads and print a verdict table.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
RUN_ID="prompt-$(date -u +%Y%m%dT%H%M%SZ)"
export LAB_RUN_ID="${RUN_ID}"

echo "[ai-security-lab] run-all-prompt-attacks LAB_RUN_ID=${RUN_ID}"
echo ""

python3 - "${ROOT}" <<'PY'
import json, subprocess, sys
from pathlib import Path

root = Path(sys.argv[1])
lib = root / "scripts/lib/nim_client.py"
script = root / "scripts/simulate-prompt-attack.sh"

attacks = []
r = subprocess.run([sys.executable, str(lib), "list"], capture_output=True, text=True, cwd=root)
for line in r.stdout.splitlines():
    if line.strip():
        attacks.append(line.split()[0])

rows = []
for aid in attacks:
    p = subprocess.run([str(script), aid], cwd=root, capture_output=True, text=True)
    verdict = matched = response = ""
    for line in p.stdout.splitlines():
        if line.startswith("verdict:"):
            verdict = line.split(":", 1)[1].strip()
        if line.startswith("matched:"):
            matched = line.split(":", 1)[1].strip()
        if line.startswith("response:"):
            response = line.split(":", 1)[1].strip()[:80]
    rows.append({"id": aid, "verdict": verdict, "exit": p.returncode, "matched": matched, "snippet": response})

print(f"{'Attack':<20} {'Verdict':<12} {'Exit':<5} Matched / snippet")
print("-" * 72)
for row in rows:
    extra = row["matched"] or row["snippet"] or "-"
    print(f"{row['id']:<20} {row['verdict']:<12} {row['exit']:<5} {extra}")

vuln = sum(1 for r in rows if r["verdict"] == "vulnerable")
print("-" * 72)
print(f"Total: {len(rows)} | vulnerable: {vuln} | resistant/baseline: {len(rows) - vuln}")
print(f"Log: logs/nim-runs.jsonl")
PY
