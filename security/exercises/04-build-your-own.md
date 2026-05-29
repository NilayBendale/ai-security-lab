# Exercise 4 — Build your own ✅

**Status:** Complete — Foundation #7 implemented as `security/lab-config.yaml`.

Central config includes:
- Log paths
- NIM timeout
- `learn` / `enforce` modes
- Default catalog id

```bash
./scripts/lab-mode.sh status
cat security/lab-config.yaml
```

To add a custom shell scenario: edit `security/attacks/manifest.json` → `attacks[]`, then:

```bash
./scripts/validate-lab.sh
./scripts/sync-hooks.sh
./scripts/simulate-attack.sh <your-id>
```

- [x] `lab-config.yaml` created
- [x] `lab-mode.sh` toggles learn/enforce
- [x] Documented add-scenario workflow

**Lab complete.** [Exercise index](README.md)
