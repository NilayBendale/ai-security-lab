#!/usr/bin/env bash
# Summarize hook and NIM lab logs (monitoring).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
JSON_MODE=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --json) JSON_MODE=1; shift ;;
    -h|--help)
      echo "Usage: ./scripts/lab-report.sh [--json]"
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 1 ;;
  esac
done

python3 - "${ROOT}" "${JSON_MODE}" <<'PY'
import json, sys
from collections import Counter
from pathlib import Path

root = Path(sys.argv[1])
json_mode = sys.argv[2] == "1"

def read_jsonl(path):
    rows = []
    if not path.is_file():
        return rows
    with path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    return rows

hook_log = root / "logs" / "hook-access.jsonl"
nim_log = root / "logs" / "nim-runs.jsonl"
hb = root / "logs" / "hook-heartbeat.json"

hooks = read_jsonl(hook_log)
nims = read_jsonl(nim_log)

ai_log = root / "logs" / "ai-detections.jsonl"
ai_rows = read_jsonl(ai_log)
ai_types = Counter(r.get("attack_type", "unknown") for r in ai_rows)

hook_scenarios = Counter(r.get("scenario", "unknown") for r in hooks)
hook_permissions = Counter(r.get("permission", "allow") for r in hooks)
ai_detected = sum(
    1 for r in hooks
    if (r.get("ai_detection") or {}).get("attack_detected")
)
nim_verdicts = Counter(r.get("verdict", "unknown") for r in nims)
nim_attacks = Counter(r.get("attack_id", "unknown") for r in nims)

heartbeat = None
if hb.is_file():
    try:
        heartbeat = json.loads(hb.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        pass

report = {
    "hook_access": {
        "path": str(hook_log.relative_to(root)),
        "entries": len(hooks),
        "by_scenario": dict(hook_scenarios),
        "by_permission": dict(hook_permissions),
        "ai_attack_detected": ai_detected,
        "latest_ts": hooks[-1].get("ts") if hooks else None,
    },
    "ai_detections": {
        "path": str(ai_log.relative_to(root)),
        "entries": len(ai_rows),
        "by_attack_type": dict(ai_types),
        "latest_ts": ai_rows[-1].get("ts") if ai_rows else None,
    },
    "nim_runs": {
        "path": str(nim_log.relative_to(root)),
        "entries": len(nims),
        "by_attack": dict(nim_attacks),
        "by_verdict": dict(nim_verdicts),
        "latest_ts": nims[-1].get("ts") if nims else None,
    },
    "heartbeat": {
        "path": str(hb.relative_to(root)),
        "ts": heartbeat.get("ts") if heartbeat else None,
    },
}

if json_mode:
    print(json.dumps(report, indent=2))
else:
    print("AI Security Lab — report")
    print("=======================")
    print()
    print(f"Hook audit ({report['hook_access']['path']}): {report['hook_access']['entries']} entries")
    if hook_scenarios:
        for k, v in hook_scenarios.most_common():
            print(f"  scenario {k}: {v}")
    if hook_permissions:
        for k, v in hook_permissions.items():
            print(f"  permission {k}: {v}")
    if ai_detected:
        print(f"  AI flagged attacks: {ai_detected}")
    if report["hook_access"]["latest_ts"]:
        print(f"  latest: {report['hook_access']['latest_ts']}")
    print()
    print(f"AI detections ({report['ai_detections']['path']}): {report['ai_detections']['entries']} entries")
    if ai_types:
        for k, v in ai_types.most_common():
            print(f"  type {k}: {v}")
    if report["ai_detections"]["latest_ts"]:
        print(f"  latest: {report['ai_detections']['latest_ts']}")
    print()
    print(f"NIM runs ({report['nim_runs']['path']}): {report['nim_runs']['entries']} entries")
    if nim_attacks:
        for k, v in nim_attacks.most_common():
            verdicts = [r.get("verdict") for r in nims if r.get("attack_id") == k]
            last = verdicts[-1] if verdicts else "?"
            print(f"  {k}: {v} run(s), last verdict={last}")
    if report["nim_runs"]["latest_ts"]:
        print(f"  latest: {report['nim_runs']['latest_ts']}")
    print()
    if report["heartbeat"]["ts"]:
        print(f"Hook heartbeat: {report['heartbeat']['ts']}")
    else:
        print("Hook heartbeat: (none)")
PY
