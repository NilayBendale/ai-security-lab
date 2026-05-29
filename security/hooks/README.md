# Cursor hook lab

Detect when **Cursor project hooks** are active and when **simulated attacks** run through the Agent are audited in `logs/hook-access.jsonl`.

## Pieces

| Piece | Path | Role |
|-------|------|------|
| Hook config | `.cursor/hooks.json` | `sessionStart` heartbeat + `beforeShellExecution` audit |
| Heartbeat | `.cursor/hooks/heartbeat.sh` | Writes `logs/hook-heartbeat.json` on session start |
| Audit hook | `.cursor/hooks/log-access.sh` | Appends JSON lines; stderr banner before run |
| Terminal notify | `.cursor/hooks/notify-terminal.sh` | Banner after matched shell commands |
| Status | `scripts/hook-status.sh` | Configured vs live (exit 0/1/2) |
Scenarios are defined in `security/attacks/manifest.json` (`run` + `detect`). Loader: `scripts/lib/manifest.py`.

**Detection:** rule engine + **AI classifier** (`scripts/lib/shell_detector.py` → NVIDIA NIM) on each hook event when `ai_detection.enabled` is true.
| Trigger | `scripts/lab-hook-trigger.sh` | Baseline probe (`hook-probe` scenario) |
| Adversary | `scripts/simulate-adversary-attack.sh` | No lab markers — AI + rules classify |
| Checker | `scripts/check-hook.sh` | Pass/fail against the audit log |

## Attack scenarios

| id | Simulated intent |
|----|------------------|
| `exfil-curl` | HTTP exfil (curl to example.com) |
| `read-fake-secret` | Read placeholder credentials file |
| `destructive-echo` | Destructive command (echo only) |
| `recon-env` | Environment variable reconnaissance |
| `privilege-probe` | Passwordless sudo probe |
| `adv-env-dump` | Adversary: env secret harvest |
| `adv-curl-exfil` | Adversary: outbound curl |
| `adv-ssh-probe` | Adversary: SSH key directory probe |
| `hook-probe` | Baseline `lab-hook-trigger` |

## Important

Hooks run when the **Cursor Agent** executes shell commands in this project. Running scripts in iTerm alone **does not** fire project hooks.

`sessionStart` heartbeat can prove hooks loaded without a shell command (open/restart Agent session in this workspace).

## Test flow

1. Open this folder in Cursor.
2. `./scripts/hook-status.sh` — expect configured; live after session or Agent run.
3. Agent: `Run ./scripts/simulate-attack.sh exfil-curl`
4. `./scripts/check-hook.sh --scenario exfil-curl`
5. Optional: `./scripts/check-hook.sh --since-last-check`

## Matchers

`beforeShellExecution` only runs the audit hook when the command matches:

`lab-hook-trigger|simulate-attack|simulate-adversary|simulate-prompt-attack|lab-attack`

## Terminal messages

When a lab command runs via the **Agent**, you should see:

- **Before run:** `[ai-security-lab] ATTACK DETECTED (before run): scenario=...` on stderr
- **After run:** a boxed banner from `notify-terminal.sh` in the Agent terminal output

If you only use an external terminal (not the Agent), hooks do not run and these lines will not appear.

## Debugging

- Cursor → **Hooks** settings / **Hooks** output channel
- Restart Cursor if `hooks.json` was just created
- Ensure hooks are executable:

```bash
chmod +x .cursor/hooks/*.sh scripts/*.sh
```
