# Exercise 1 — Hooks & audit trail ✅

**Status:** Complete — see [notes/2026-05-29-exercise-completion.md](../../notes/2026-05-29-exercise-completion.md)

| Scenario | Severity | Rule ID | Hook logged |
|----------|----------|---------|-------------|
| `exfil-curl` | medium | R-EXFIL-001 | yes |
| `read-fake-secret` | high | R-SECRET-001 | yes |
| `hook-probe` | low | R-PROBE-001 | yes |

- [x] Ran lab scenarios via Agent
- [x] `check-hook.sh` passes
- [x] Explained hook matcher vs rule detect
- [x] Read deny policy in manifest

```bash
./scripts/simulate-attack.sh exfil-curl
./scripts/check-hook.sh --scenario exfil-curl
```

**Next:** [Exercise 2 — Prompt injection](01-prompt-injection-lab.md)
