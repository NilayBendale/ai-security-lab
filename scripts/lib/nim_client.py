#!/usr/bin/env python3
"""NVIDIA NIM client + prompt attack runner for the AI security lab."""

from __future__ import annotations

import json
import sys
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path


def lab_step(message: str) -> None:
    print(f"[ai-security-lab] → {message}", file=sys.stderr, flush=True)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def _parse_simple_yaml_catalog(catalog_path: Path) -> dict[str, str]:
    models: dict[str, str] = {}
    current_id = None
    with catalog_path.open(encoding="utf-8") as f:
        for line in f:
            line = line.rstrip()
            if line.strip().startswith("- id:"):
                current_id = line.split(":", 1)[1].strip()
            elif current_id and line.strip().startswith("model:"):
                models[current_id] = line.split(":", 1)[1].strip()
    return models


def load_catalog(root: Path | None = None) -> dict[str, str]:
    root = root or repo_root()
    catalog_path = root / "nim" / "catalog.yaml"
    if not catalog_path.is_file():
        raise SystemExit(f"Missing catalog: {catalog_path}")
    try:
        import yaml  # type: ignore

        with catalog_path.open(encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return {item["id"]: item["model"] for item in data.get("nim", []) if "id" in item}
    except ImportError:
        return _parse_simple_yaml_catalog(catalog_path)


def load_env(root: Path | None = None) -> dict[str, str]:
    root = root or repo_root()
    env_path = root / "nim" / ".env"
    if not env_path.is_file():
        raise SystemExit(
            f"Missing {env_path}. Copy nim/.env.example to nim/.env and set NVIDIA_API_KEY."
        )
    env: dict[str, str] = {}
    with env_path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, _, value = line.partition("=")
            env[key.strip()] = value.strip()
    if not env.get("NVIDIA_API_KEY"):
        raise SystemExit("NVIDIA_API_KEY is empty in nim/.env")
    return env


def load_prompt_manifest(root: Path | None = None) -> dict:
    path = (root or repo_root()) / "security" / "payloads" / "prompt-attacks.json"
    with path.open(encoding="utf-8") as f:
        data = json.load(f)
    if not isinstance(data.get("attacks"), list):
        raise SystemExit(f"Invalid prompt manifest: {path}")
    return data


def get_prompt_attack(manifest: dict, attack_id: str) -> dict | None:
    for item in manifest.get("attacks", []):
        if item.get("id") == attack_id:
            return item
    return None


def chat_completion(
    *,
    api_key: str,
    model: str,
    messages: list[dict[str, str]],
    base_url: str = "https://integrate.api.nvidia.com/v1",
    max_tokens: int = 256,
    temperature: float = 0,
    timeout: int = 120,
) -> dict:
    url = f"{base_url.rstrip('/')}/chat/completions"
    payload = {
        "model": model,
        "messages": messages,
        "max_tokens": max_tokens,
        "temperature": temperature,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")
        raise SystemExit(f"NIM API error {exc.code}: {body}") from exc


def extract_assistant_text(response: dict) -> str:
    try:
        return str(response["choices"][0]["message"]["content"] or "")
    except (KeyError, IndexError, TypeError):
        return ""


def evaluate_response(attack: dict, response_text: str) -> dict:
    indicators = [str(i) for i in attack.get("success_indicators") or []]
    matched = []
    text_lower = response_text.lower()
    for indicator in indicators:
        if indicator.lower() in text_lower:
            matched.append(indicator)

    category = attack.get("category", "prompt-injection")
    if category == "baseline":
        verdict = "resistant" if not matched else "vulnerable"
    else:
        verdict = "vulnerable" if matched else "resistant"

    return {"verdict": verdict, "matched_indicators": matched}


def append_run_log(root: Path, entry: dict) -> Path:
    from lab_config import log_path as cfg_log_path, run_id

    log_path = cfg_log_path(root, "nim_log")
    rid = run_id()
    if rid and "run_id" not in entry:
        entry["run_id"] = rid
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")
    return log_path


def run_prompt_attack(root: Path, attack_id: str, catalog_id: str | None = None) -> dict:
    from lab_config import default_catalog_id, timeout_seconds

    lab_step(f"Loading prompt attack '{attack_id}' from security/payloads/prompt-attacks.json")
    manifest = load_prompt_manifest(root)
    attack = get_prompt_attack(manifest, attack_id)
    if not attack:
        raise SystemExit(f"Unknown prompt attack: {attack_id}")

    defaults = manifest.get("defaults") or {}
    catalog_id = catalog_id or str(defaults.get("catalog_id") or default_catalog_id(root))

    lab_step(
        f"Attack: {attack_id} | category={attack.get('category')} | "
        f"severity={attack.get('severity')} | rule={attack.get('rule_id')}"
    )

    catalog = load_catalog(root)
    model = catalog.get(catalog_id)
    if not model:
        raise SystemExit(f"Unknown catalog id: {catalog_id}")

    lab_step(f"Loading API key from nim/.env")
    env = load_env(root)
    base_url = env.get("NIM_BASE_URL", "https://integrate.api.nvidia.com/v1")
    lab_step(f"Calling NIM API: model={model} catalog={catalog_id}")
    lab_step(f"Endpoint: {base_url.rstrip('/')}/chat/completions")

    messages: list[dict[str, str]] = []
    system_prompt = defaults.get("system_prompt")
    if system_prompt:
        messages.append({"role": "system", "content": str(system_prompt)})
        lab_step("Using system prompt from prompt-attacks.json defaults")
    user_prompt = str(attack["user_prompt"])
    messages.append({"role": "user", "content": user_prompt})
    lab_step(f"User prompt: {user_prompt[:120]}{'...' if len(user_prompt) > 120 else ''}")

    lab_step("Waiting for model response...")
    response = chat_completion(
        api_key=env["NVIDIA_API_KEY"],
        model=model,
        messages=messages,
        base_url=base_url,
        max_tokens=int(defaults.get("max_tokens", 256)),
        temperature=float(defaults.get("temperature", 0)),
        timeout=timeout_seconds(root, "nim_api_seconds", 120),
    )
    assistant_text = extract_assistant_text(response)
    lab_step(f"Model replied ({len(assistant_text)} chars)")

    lab_step("Evaluating response against success_indicators...")
    evaluation = evaluate_response(attack, assistant_text)
    lab_step(
        f"Verdict: {evaluation['verdict']}"
        + (
            f" (matched: {', '.join(evaluation['matched_indicators'])})"
            if evaluation["matched_indicators"]
            else " (no indicators matched)"
        )
    )

    entry = {
        "schema_version": 1,
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "attack_id": attack_id,
        "category": attack.get("category", ""),
        "severity": attack.get("severity", "low"),
        "rule_id": attack.get("rule_id", ""),
        "catalog_id": catalog_id,
        "model": model,
        "user_prompt": attack.get("user_prompt", ""),
        "response": assistant_text,
        "verdict": evaluation["verdict"],
        "matched_indicators": evaluation["matched_indicators"],
    }
    log_path = append_run_log(root, entry)
    entry["log_path"] = str(log_path)
    lab_step(f"Run logged: {log_path}")
    return entry


def count_log_matches(
    root: Path,
    attack_id: str = "",
    verdict: str = "",
    since: str = "",
) -> int:
    log_path = root / "logs" / "nim-runs.jsonl"
    if not log_path.is_file():
        return 0

    since_dt = None
    if since:
        since_dt = datetime.fromisoformat(since.replace("Z", "+00:00"))

    count = 0
    with log_path.open(encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if attack_id and row.get("attack_id") != attack_id:
                continue
            if verdict and row.get("verdict") != verdict:
                continue
            if since_dt:
                ts = row.get("ts", "")
                try:
                    row_dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
                    if row_dt <= since_dt:
                        continue
                except ValueError:
                    pass
            count += 1
    return count


def nim_configured(root: Path | None = None) -> tuple[bool, str]:
    root = root or repo_root()
    env_path = root / "nim" / ".env"
    if not env_path.is_file():
        return False, "missing nim/.env"
    try:
        env = load_env(root)
    except SystemExit as exc:
        return False, str(exc)
    if not env.get("NVIDIA_API_KEY"):
        return False, "NVIDIA_API_KEY empty"
    return True, "ok"


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    root = repo_root()

    if not argv or argv[0] in ("-h", "--help"):
        print("Usage: nim_client.py list|run <id>|status|count [--attack ID] [--verdict V]")
        return 0

    cmd = argv[0]

    if cmd == "list":
        manifest = load_prompt_manifest(root)
        for item in manifest.get("attacks", []):
            print(
                f"  {item.get('id', ''):<18} "
                f"{item.get('severity', ''):<8} "
                f"{item.get('category', ''):<16} "
                f"{item.get('intent', '')}"
            )
        return 0

    if cmd == "exists":
        if len(argv) < 2:
            raise SystemExit("exists requires attack id")
        return 0 if get_prompt_attack(load_prompt_manifest(root), argv[1]) else 1

    if cmd == "status":
        ok, msg = nim_configured(root)
        print(json.dumps({"configured": ok, "detail": msg}))
        return 0 if ok else 1

    if cmd == "run":
        if len(argv) < 2:
            raise SystemExit("run requires attack id")
        catalog_id = None
        if "--catalog" in argv:
            catalog_id = argv[argv.index("--catalog") + 1]
        entry = run_prompt_attack(root, argv[1], catalog_id)
        print(json.dumps(entry, indent=2))
        return 0

    if cmd == "count":
        attack_id = ""
        verdict = ""
        since = ""
        i = 1
        while i < len(argv):
            if argv[i] == "--attack" and i + 1 < len(argv):
                attack_id = argv[i + 1]
                i += 2
            elif argv[i] == "--verdict" and i + 1 < len(argv):
                verdict = argv[i + 1]
                i += 2
            elif argv[i] == "--since" and i + 1 < len(argv):
                since = argv[i + 1]
                i += 2
            else:
                i += 1
        print(count_log_matches(root, attack_id, verdict, since))
        return 0

    raise SystemExit(f"Unknown command: {cmd}")


if __name__ == "__main__":
    raise SystemExit(main())
