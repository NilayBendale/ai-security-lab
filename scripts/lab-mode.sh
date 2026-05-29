#!/usr/bin/env bash
# Switch lab between learn (monitor) and enforce (AI can block) modes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${ROOT}/security/lab-config.yaml"
MANIFEST="${ROOT}/security/attacks/manifest.json"

usage() {
  cat <<'EOF'
Usage: ./scripts/lab-mode.sh [learn|enforce|status]

  learn    AI logs recommendations but does not block (default)
  enforce  AI deny recommendations block Agent shell commands
  status   Show current mode and policy flags
EOF
}

show_status() {
  python3 - "${ROOT}" <<'PY'
import json, sys
from pathlib import Path
sys.path.insert(0, str(Path(sys.argv[1]) / "scripts" / "lib"))
from lab_config import lab_mode, mode_policy, load_lab_config

root = Path(sys.argv[1])
manifest = json.loads((root / "security/attacks/manifest.json").read_text())
ai = manifest.get("ai_detection") or {}
policy = mode_policy(root)
print(f"lab-config mode: {lab_mode(root)}")
print(f"manifest deny_on_recommendation: {ai.get('deny_on_recommendation')}")
print(f"manifest deny_high_severity: {ai.get('deny_high_severity')}")
print(f"lab-config policy for mode: {policy}")
PY
}

set_mode() {
  local mode="$1"
  python3 - "${ROOT}" "${mode}" <<'PY'
import json, sys
from pathlib import Path

root = Path(sys.argv[1])
mode = sys.argv[2]
config_path = root / "security" / "lab-config.yaml"
manifest_path = root / "security" / "attacks" / "manifest.json"

text = config_path.read_text(encoding="utf-8")
if "lab_mode:" in text:
    import re
    text = re.sub(r"lab_mode:\s*\S+", f"lab_mode: {mode}", text, count=1)
    config_path.write_text(text, encoding="utf-8")

manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
cfg = {}
try:
    import yaml
    with (root / "security" / "lab-config.yaml").open() as f:
        full = yaml.safe_load(f)
    cfg = (full.get("modes") or {}).get(mode) or {}
except ImportError:
    cfg = (
        {"deny_on_recommendation": False, "deny_high_severity": False}
        if mode == "learn"
        else {"deny_on_recommendation": True, "deny_high_severity": True}
    )

ai = manifest.setdefault("ai_detection", {})
ai["deny_on_recommendation"] = bool(cfg.get("deny_on_recommendation", mode == "enforce"))
ai["deny_high_severity"] = bool(cfg.get("deny_high_severity", mode == "enforce"))
manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
print(f"Lab mode set to: {mode}")
print(f"  deny_on_recommendation: {ai['deny_on_recommendation']}")
print(f"  deny_high_severity: {ai['deny_high_severity']}")
PY
}

case "${1:-status}" in
  -h|--help) usage; exit 0 ;;
  learn|enforce) set_mode "$1"; show_status ;;
  status) show_status ;;
  *) echo "Unknown mode: $1" >&2; usage >&2; exit 1 ;;
esac
