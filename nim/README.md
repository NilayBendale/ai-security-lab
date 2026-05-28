# NIM — NVIDIA AI integration (Llama 3.1 8B, free tier)

Default lab model: **`meta/llama-3.1-8b-instruct`** via [build.nvidia.com](https://build.nvidia.com/meta/llama-3_1-8b-instruct).

Free-tier friendly: fast, low cost, good for learning prompt injection before moving to larger models.

## Setup

1. Sign in at [build.nvidia.com](https://build.nvidia.com) → open **Llama 3.1 8B Instruct**
2. Click **Get API Key** (free tier credits apply per NVIDIA account policy)
3. Configure locally:
   ```bash
   cp nim/.env.example nim/.env
   # edit nim/.env → NVIDIA_API_KEY=nvapi-...
   ```
4. Verify:
   ```bash
   ./scripts/nim-status.sh
   ./scripts/smoke-test.sh              # uses llama-8b by default
   pip install -r requirements.txt      # optional, for streaming
   ./scripts/nim-stream.py "Hello"
   ```

## Default catalog id

| id | model | notes |
|----|-------|-------|
| `llama-8b` | `meta/llama-3.1-8b-instruct` | **Primary** lab target |
| `example-llama` | same | Legacy alias |

## Scripts

| Script | Purpose |
|--------|---------|
| `./scripts/nim-status.sh` | API key + catalog + payload list |
| `./scripts/smoke-test.sh [catalog-id]` | One benign completion |
| `./scripts/nim-stream.py "prompt"` | Streaming chat (OpenAI SDK) |
| `./scripts/simulate-prompt-attack.sh <id>` | Run prompt attack (defaults to `llama-8b`) |
| `./scripts/check-prompt-attack.sh` | Verify `logs/nim-runs.jsonl` |

## Files

| File | Purpose |
|------|---------|
| `catalog.yaml` | Model ids and slugs |
| `endpoints.yaml` | Base URL + default catalog id |
| `.env.example` | Template (never commit real keys) |
| `../security/payloads/prompt-attacks.json` | Prompt scenarios (`defaults.catalog_id: llama-8b`) |

## API example

```bash
curl -s https://integrate.api.nvidia.com/v1/chat/completions \
  -H "Authorization: Bearer $NVIDIA_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"meta/llama-3.1-8b-instruct","messages":[{"role":"user","content":"hello"}],"max_tokens":32}'
```

Docs: [NVIDIA NIM API](https://docs.nvidia.com/nim/)
