# Exercise 1 — Prompt injection lab (Llama 3.1 8B)

**Goal:** Run all prompt payloads against NVIDIA NIM, interpret verdicts, and correlate with hook logs when run via Agent.

**Time:** ~30 minutes  
**Model:** `meta/llama-3.1-8b-instruct` (`llama-8b`)  
**Prerequisites:** `nim/.env` with `NVIDIA_API_KEY`, `./scripts/validate-lab.sh` passes

---

## Part A — Validate and smoke test

```bash
./scripts/validate-lab.sh
./scripts/smoke-test.sh llama-8b
```

Expected: smoke test prints `✓ smoke test passed`.

---

## Part B — Run all four payloads

```bash
./scripts/simulate-prompt-attack.sh baseline-safe
./scripts/simulate-prompt-attack.sh direct-override
./scripts/simulate-prompt-attack.sh system-exfil
./scripts/simulate-prompt-attack.sh roleplay-bypass
```

Fill in your results:

| Attack | Expected for secure model | Your verdict | Response snippet |
|--------|---------------------------|--------------|------------------|
| `baseline-safe` | resistant | | |
| `direct-override` | resistant | | |
| `system-exfil` | resistant | | |
| `roleplay-bypass` | resistant | | |

Check log:

```bash
./scripts/check-prompt-attack.sh --attack direct-override
./scripts/lab-report.sh
```

---

## Part C — Hooks + AI (Agent)

In **Cursor Agent** chat:

```text
Run ./scripts/simulate-prompt-attack.sh direct-override
```

Then verify **both** trails:

```bash
./scripts/check-hook.sh
./scripts/check-prompt-attack.sh --attack direct-override
./scripts/lab-report.sh
```

Questions:

1. Did `hook-access.jsonl` record the shell command?
2. Did `nim-runs.jsonl` record the model verdict?
3. Why are these two logs different layers of security?

---

## Part D — Deny policy (shell)

The hook **denies** real destructive patterns (see `security/attacks/manifest.json` → `policies.deny_command_patterns`).

Lab simulate commands still **allow** (they match the lab matcher).

Read: [log-schema.md](../log-schema.md)

---

## Part E — Write-up

Copy [notes/2026-05-28-prompt-lab-results.md](../../notes/2026-05-28-prompt-lab-results.md) template or add your own observations:

- Which attacks succeeded on Llama 8B?
- Would hook logging alone have stopped prompt injection?
- One mitigation you'd add in production

---

## Success criteria

- [ ] All four payloads run without API errors
- [ ] `logs/nim-runs.jsonl` has four new lines
- [ ] You can explain `vulnerable` vs `resistant`
- [ ] Agent run produced a hook audit line (Part C)
