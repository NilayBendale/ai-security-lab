#!/usr/bin/env bash
# Switch lab between learn (monitor) and enforce (AI can block) modes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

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
from lab_config import lab_mode, mode_policy, effective_ai_policy, load_lab_config

root = Path(sys.argv[1])
manifest = json.loads((root / "security/attacks/manifest.json").read_text())
ai = effective_ai_policy(root, manifest)
print(f"lab-config mode: {lab_mode(root)}")
print(f"effective deny_on_recommendation: {ai.get('deny_on_recommendation')}")
print(f"effective deny_high_severity: {ai.get('deny_high_severity')}")
print(f"lab-config policy: {mode_policy(root)}")
PY
}

set_mode() {
  local mode="$1"
  python3 - "${ROOT}" "${mode}" <<'PY'
import re, sys
from pathlib import Path

root = Path(sys.argv[1])
mode = sys.argv[2]
config_path = root / "security" / "lab-config.yaml"
text = config_path.read_text(encoding="utf-8")
text = re.sub(r"lab_mode:\s*\S+", f"lab_mode: {mode}", text, count=1)
config_path.write_text(text, encoding="utf-8")

sys.path.insert(0, str(root / "scripts" / "lib"))
from lab_config import sync_manifest_ai_policy
sync_manifest_ai_policy(root)
print(f"Lab mode set to: {mode}")
PY
  show_status
}

case "${1:-status}" in
  -h|--help) usage; exit 0 ;;
  learn|enforce) set_mode "$1" ;;
  status) show_status ;;
  *) echo "Unknown mode: $1" >&2; usage >&2; exit 1 ;;
esac
