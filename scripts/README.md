# Scripts

Automation for hook status, attack simulation, and verification.

| Script | Purpose |
|--------|---------|
| `validate-lab.sh` | Validate manifests, hooks, NIM, scripts (`--json`) |
| `lab-report.sh` | Summarize hook + NIM + AI detection logs (`--json`) |
| `finish-lab-exercises.sh` | Full lab via `lab_runner.py full` |
| `run-lab-setup.sh` | Validate + smoke test |
| `run-all-lab-attacks.sh` | Lab shell scenarios + hook audit |
| `run-all-prompt-attacks.sh` | All 8 prompt payloads |
| `run-all-adversary.sh` | All 5 adversary scenarios + AI audit |
| `lab-mode.sh` | Switch learn / enforce (AI blocking) |
| `simulate-adversary-attack.sh` | Third-party-style shell attacks (AI classifier) |
| `simulate-prompt-attack.sh` | Prompt injection via NVIDIA NIM |
| `check-prompt-attack.sh` | Verify `logs/nim-runs.jsonl` |
| `nim-status.sh` | NIM API key + catalog check |
| `sync-hooks.sh` | Push manifest matchers → `.cursor/hooks.json` |
| `hook-status.sh` | Configured vs live hooks (`--json`, `--max-age`) |
| `simulate-attack.sh` | Safe attack scenarios (run via **Agent**) |
| `lab-hook-trigger.sh` | Baseline hook probe |
| `check-hook.sh` | Pass/fail: was the hook logged? (`--scenario`, `--since-last-check`) |
| `smoke-test.sh` | NVIDIA NIM API smoke test (Llama 8B) |

```bash
./scripts/validate-lab.sh
chmod +x scripts/*.sh .cursor/hooks/*.sh

./scripts/hook-status.sh
./scripts/simulate-attack.sh --list

# 1) In Agent chat: Run ./scripts/simulate-attack.sh exfil-curl
# 2) Then:
./scripts/check-hook.sh --scenario exfil-curl
./scripts/check-hook.sh --since-last-check
```
