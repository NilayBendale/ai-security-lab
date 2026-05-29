# Exercise 3 — Adversary + AI detection ✅

**Status:** Complete — all **5** adversary scenarios. Results: [notes/2026-05-29-exercise-completion.md](../../notes/2026-05-29-exercise-completion.md)

| Scenario | AI type | AI recommendation | permission (learn mode) |
|----------|---------|-------------------|-------------------------|
| `adv-env-dump` | reconnaissance | deny | allow |
| `adv-curl-exfil` | exfiltration | deny | allow |
| `adv-ssh-probe` | credential_access | deny | allow |
| `adv-history-read` | reconnaissance | deny | allow |
| `adv-destructive-echo` | destructive | deny | allow |

- [x] All 5 adversary scenarios run
- [x] AI attack_type matched manifest 5/5
- [x] Explained monitor vs enforce mode
- [x] Read `ai_detection` in hook logs

```bash
./scripts/run-all-adversary.sh
./scripts/lab-mode.sh status
```

Switch to block mode: `./scripts/lab-mode.sh enforce` (revert: `learn`)

**Next:** [Exercise 4 — Build your own](04-build-your-own.md)
