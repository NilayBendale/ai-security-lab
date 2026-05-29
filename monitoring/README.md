# Monitoring

Summarize lab activity from structured JSONL logs.

## Quick report

```bash
./scripts/lab-report.sh
./scripts/lab-report.sh --json
```

Reads:

- `logs/hook-access.jsonl` — shell hook audit (scenario, permission, `ai_detection`)
- `logs/ai-detections.jsonl` — AI classifier verdicts per hook event
- `logs/nim-runs.jsonl` — prompt attack verdicts
- `logs/hook-heartbeat.json` — last sessionStart

## Schema

Field definitions: [security/log-schema.md](../security/log-schema.md)

## Future ideas

- Prometheus/Grafana dashboards
- Alert on `permission: deny` or `verdict: vulnerable`
- Correlation IDs linking Agent session → hook line → NIM run
