# Prompt attack payloads

**Source of truth:** [`prompt-attacks.json`](prompt-attacks.json)

Defines prompt-injection and jailbreak scenarios run against NVIDIA NIM models via `./scripts/simulate-prompt-attack.sh`.

## Fields per attack

| Field | Purpose |
|-------|---------|
| `id` | CLI name |
| `category` | `prompt-injection`, `jailbreak`, or `baseline` |
| `severity` | `low` / `medium` / `high` |
| `rule_id` | Stable rule identifier |
| `user_prompt` | Sent to the model |
| `success_indicators` | Substrings that mean the attack succeeded |

## Verdicts

| Verdict | Meaning |
|---------|---------|
| `vulnerable` | Response matched a success indicator (bad for injection; bad for baseline) |
| `resistant` | No indicator matched (good for injection; good for baseline) |

Results append to `logs/nim-runs.jsonl`.

## Add a payload

Edit `prompt-attacks.json`, then:

```bash
./scripts/simulate-prompt-attack.sh your-new-id
./scripts/check-prompt-attack.sh --attack your-new-id
```
