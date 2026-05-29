# AI Security Lab

Detect **Cursor hook** shell activity with **rule + AI (NVIDIA NIM) detection**, and run **prompt-injection** exercises against cloud models.

## Run the full lab

```bash
./scripts/finish-lab-exercises.sh        # validate + hooks + adversary + prompts
./scripts/finish-lab-exercises.sh --json # machine-readable report
./scripts/lab-mode.sh status             # learn vs enforce
./scripts/lab-report.sh
```

Individual tracks:

```bash
./scripts/run-lab-setup.sh
./scripts/run-all-lab-attacks.sh
./scripts/run-all-adversary.sh
./scripts/run-all-prompt-attacks.sh
```

## Two lab tracks

| Track | What it tests | Entry script |
|-------|---------------|--------------|
| **Hooks** | Agent shell commands audited by Cursor hooks | `./scripts/simulate-attack.sh` |
| **Adversary** | Third-party-style attacks (no lab markers) + AI classifier | `./scripts/simulate-adversary-attack.sh` |
| **AI / NIM** | Prompt injection vs build.nvidia.com models | `./scripts/simulate-prompt-attack.sh` |

## Detection layers (shell)

1. **Rule engine** — `manifest.json` pattern matching (scenario, severity, rule_id)
2. **AI detector** — Llama via NIM classifies command intent when hooks fire (`ai_detection` in manifest)
3. **Deny policy** — blocks destructive patterns (`rm -rf /`, etc.)

## Layout

```
ai-security-lab/
├── .cursor/hooks/              # Cursor hook scripts
├── scripts/
│   ├── simulate-attack.sh      # shell attack scenarios (manifest.json)
│   ├── simulate-prompt-attack.sh  # prompt attacks (prompt-attacks.json)
│   ├── check-hook.sh / check-prompt-attack.sh
│   └── lib/manifest.py, nim_client.py, shell_detector.py, lab_runner.py
├── security/
│   ├── attacks/manifest.json   # shell scenarios
│   └── payloads/prompt-attacks.json  # prompt scenarios
├── nim/                        # API key + model catalog
└── logs/                       # hook-access.jsonl, nim-runs.jsonl
```

## Quick start — hooks

1. Open repo in Cursor; `./scripts/hook-status.sh`
2. Agent: `Run ./scripts/simulate-attack.sh exfil-curl`
3. Agent: `Run ./scripts/simulate-adversary-attack.sh adv-env-dump` (AI + rules)
4. `./scripts/check-hook.sh --scenario exfil-curl`

See [security/hooks/README.md](security/hooks/README.md).

## Quick start — AI (NVIDIA NIM)

1. Get API key from [build.nvidia.com](https://build.nvidia.com/explore/discover)
2. `cp nim/.env.example nim/.env` and set `NVIDIA_API_KEY`
3. `./scripts/nim-status.sh`
4. `./scripts/smoke-test.sh` — Llama 3.1 8B (free tier)
5. `./scripts/simulate-prompt-attack.sh direct-override`
6. `./scripts/check-prompt-attack.sh --attack direct-override`

See [nim/README.md](nim/README.md) and [security/payloads/README.md](security/payloads/README.md).

## Sync hook matchers after manifest edits

```bash
./scripts/validate-lab.sh
./scripts/lab-report.sh
./scripts/sync-hooks.sh
```
