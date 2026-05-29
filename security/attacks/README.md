# Attack manifest — single source of truth (Foundation #1)

**Canonical file:** [`manifest.json`](manifest.json)

All scenario **run steps**, **detect rules**, **severity**, **rule_id**, and **hook matchers** live here. Scripts and hooks read this file — they do not duplicate logic.

## Schema

```json
{
  "version": 1,
  "hooks": {
    "shell_matcher": "lab-hook-trigger|simulate-attack|lab-attack",
    "lab_markers": ["lab-attack", "lab-hook-trigger", "simulate-attack"]
  },
  "defaults": {
    "lab_marker": "lab-attack",
    "detection_window_seconds": 30,
    "permission": "allow",
    "log_schema_version": 1
  },
  "ai_detection": {
    "enabled": true,
    "catalog_id": "llama-8b",
    "deny_on_recommendation": false,
    "deny_high_severity": false
  },
  "attacks": [
    {
      "id": "my-scenario",
      "attack_type": "exfiltration",
      "severity": "medium",
      "rule_id": "R-EXAMPLE-001",
      "intent": "Short label",
      "description": "What this simulates",
      "run": ["shell command 1", "shell command 2"],
      "detect": {
        "scenario": "my-scenario",
        "markers": ["lab-attack"],
        "command_patterns": ["scenario=my-scenario", "simulate-attack.sh my-scenario"]
      }
    }
  ]
}
```

## After editing manifest

1. Sync hook matchers into Cursor config:
   ```bash
   ./scripts/sync-hooks.sh
   ```
2. Restart Cursor (or reload window) so `.cursor/hooks.json` reloads.

## Loader (`scripts/lib/manifest.py`)

| Command | Purpose |
|---------|---------|
| `list` | Show scenarios + severity |
| `run <id>` | Execute manifest `run` steps |
| `classify '<command>'` | Classify a shell command |
| `matcher` | Print `hooks.shell_matcher` |
| `audit-before` | Hook: log + classify (stdin JSON) |
| `notify-after` | Hook: terminal banner (stdin JSON) |
| `sync-hooks` | Update `.cursor/hooks.json` matchers |

## Who reads the manifest

| Component | Uses manifest for |
|-----------|-------------------|
| `simulate-attack.sh` | `run` steps |
| `check-hook.sh` | `detect` rules |
| `log-access.sh` | classify + audit log fields + **AI detector** |
| `shell_detector.py` | NIM classifies shell commands on hook events |
| `simulate-adversary-attack.sh` | adversary scenarios (no lab markers) |
| `notify-terminal.sh` | classify + banner |
| `sync-hooks.sh` | `hooks.shell_matcher` |

## Add a scenario (no code edits)

1. Add an object to `attacks` in `manifest.json`.
2. Run `./scripts/sync-hooks.sh` if you changed `hooks.shell_matcher`.
3. `./scripts/simulate-attack.sh <id>`

## Foundation roadmap

| # | Item | Status |
|---|------|--------|
| 1 | Manifest drives **run** + **detect** + **matchers** + **severity** | **Done** |
| 2 | Shared classifier (hooks + checker) | **Done** (`manifest.py`) |
| 3 | Log schema doc + version field | **Done** — `security/log-schema.md` |
| 4 | Config-driven deny/ask | **Done** — `policies.deny_command_patterns` |
| 5 | sync-hooks from manifest | **Done** |
| 6 | validate-lab.sh | **Done** |
| 8 | AI shell detector (NIM) | **Done** — `shell_detector.py` + `ai_detection` in manifest |
| 7 | lab-config.yaml | **Done** — `security/lab-config.yaml` + `lab_config.py` |
