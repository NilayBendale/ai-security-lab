#!/usr/bin/env python3
"""Validate ai-security-lab configuration before runs or demos."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path


class Finding:
    def __init__(self, level: str, check: str, message: str):
        self.level = level  # ok | warn | error
        self.check = check
        self.message = message


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def add(findings: list[Finding], level: str, check: str, message: str) -> None:
    findings.append(Finding(level, check, message))


def check_file_exists(findings: list[Finding], path: Path, check: str, required: bool = True) -> bool:
    if path.is_file():
        add(findings, "ok", check, f"found: {path.relative_to(repo_root())}")
        return True
    if required:
        add(findings, "error", check, f"missing: {path.relative_to(repo_root())}")
    else:
        add(findings, "warn", check, f"missing (optional): {path.relative_to(repo_root())}")
    return False


def check_executable(findings: list[Finding], path: Path, check: str) -> None:
    rel = path.relative_to(repo_root())
    if not path.is_file():
        add(findings, "error", check, f"missing: {rel}")
        return
    if path.stat().st_mode & 0o111:
        add(findings, "ok", check, f"executable: {rel}")
    else:
        add(findings, "error", check, f"not executable: {rel}")


def load_json(findings: list[Finding], path: Path, check: str) -> dict | None:
    if not check_file_exists(findings, path, check):
        return None
    try:
        with path.open(encoding="utf-8") as f:
            data = json.load(f)
        add(findings, "ok", f"{check}:parse", "valid JSON")
        return data
    except json.JSONDecodeError as exc:
        add(findings, "error", f"{check}:parse", str(exc))
        return None


def validate_shell_manifest(findings: list[Finding], root: Path) -> dict | None:
    path = root / "security" / "attacks" / "manifest.json"
    data = load_json(findings, path, "shell-manifest")
    if not data:
        return None

    if data.get("version") != 1:
        add(findings, "warn", "shell-manifest:version", "expected version 1")

    ai_cfg = data.get("ai_detection") or {}
    if ai_cfg.get("enabled"):
        add(findings, "ok", "shell-manifest:ai", "ai_detection.enabled=true")
    else:
        add(findings, "warn", "shell-manifest:ai", "ai_detection disabled or missing")

    hooks = data.get("hooks") or {}
    matcher = hooks.get("shell_matcher", "")
    if not matcher:
        add(findings, "error", "shell-manifest:matcher", "hooks.shell_matcher is empty")
    else:
        add(findings, "ok", "shell-manifest:matcher", matcher)

    attacks = data.get("attacks")
    if not isinstance(attacks, list) or not attacks:
        add(findings, "error", "shell-manifest:attacks", "attacks must be a non-empty list")
        return data

    ids: set[str] = set()
    for i, attack in enumerate(attacks):
        aid = attack.get("id")
        if not aid:
            add(findings, "error", "shell-manifest:attacks", f"attack[{i}] missing id")
            continue
        if aid in ids:
            add(findings, "error", "shell-manifest:attacks", f"duplicate id: {aid}")
        ids.add(aid)
        if not attack.get("run"):
            add(findings, "error", "shell-manifest:attacks", f"{aid}: missing run steps")
        detect = attack.get("detect") or {}
        if not detect.get("scenario"):
            add(findings, "warn", "shell-manifest:attacks", f"{aid}: detect.scenario not set")
        if not detect.get("command_patterns"):
            add(findings, "warn", "shell-manifest:attacks", f"{aid}: detect.command_patterns empty")

    add(findings, "ok", "shell-manifest:attacks", f"{len(attacks)} scenario(s)")
    return data


def validate_prompt_manifest(findings: list[Finding], root: Path) -> dict | None:
    path = root / "security" / "payloads" / "prompt-attacks.json"
    data = load_json(findings, path, "prompt-manifest")
    if not data:
        return None

    defaults = data.get("defaults") or {}
    catalog_id = defaults.get("catalog_id")
    if not catalog_id:
        add(findings, "warn", "prompt-manifest:defaults", "defaults.catalog_id not set")
    else:
        add(findings, "ok", "prompt-manifest:defaults", f"catalog_id={catalog_id}")

    attacks = data.get("attacks")
    if not isinstance(attacks, list) or not attacks:
        add(findings, "error", "prompt-manifest:attacks", "attacks must be a non-empty list")
        return data

    ids: set[str] = set()
    for i, attack in enumerate(attacks):
        aid = attack.get("id")
        if not aid:
            add(findings, "error", "prompt-manifest:attacks", f"attack[{i}] missing id")
            continue
        if aid in ids:
            add(findings, "error", "prompt-manifest:attacks", f"duplicate id: {aid}")
        ids.add(aid)
        if not attack.get("user_prompt"):
            add(findings, "error", "prompt-manifest:attacks", f"{aid}: missing user_prompt")
        if "success_indicators" not in attack:
            add(findings, "warn", "prompt-manifest:attacks", f"{aid}: no success_indicators")

    add(findings, "ok", "prompt-manifest:attacks", f"{len(attacks)} payload(s)")
    return data


def validate_hooks_sync(findings: list[Finding], root: Path, shell_manifest: dict | None) -> None:
    hooks_path = root / ".cursor" / "hooks.json"
    data = load_json(findings, hooks_path, "hooks-json")
    if not data or not shell_manifest:
        return

    expected = (shell_manifest.get("hooks") or {}).get("shell_matcher", "")
    hooks = data.get("hooks") or {}
    for event in ("beforeShellExecution", "afterShellExecution"):
        entries = hooks.get(event) or []
        if not entries:
            add(findings, "warn", "hooks-json", f"missing {event} hook")
            continue
        for entry in entries:
            actual = entry.get("matcher", "")
            if actual == expected:
                add(findings, "ok", f"hooks-json:{event}", f"matcher in sync")
            else:
                add(
                    findings,
                    "warn",
                    f"hooks-json:{event}",
                    f"matcher drift (run ./scripts/sync-hooks.sh): expected '{expected}', got '{actual}'",
                )


def validate_nim(findings: list[Finding], root: Path, prompt_manifest: dict | None) -> None:
    catalog_path = root / "nim" / "catalog.yaml"
    if not check_file_exists(findings, catalog_path, "nim:catalog"):
        return

    text = catalog_path.read_text(encoding="utf-8")
    ids = re.findall(r"^\s*- id:\s*(\S+)", text, re.MULTILINE)
    models = re.findall(r"^\s*model:\s*(\S+)", text, re.MULTILINE)
    if not ids:
        add(findings, "error", "nim:catalog", "no catalog ids found")
    else:
        add(findings, "ok", "nim:catalog", f"ids: {', '.join(ids)}")

    wanted = None
    if prompt_manifest:
        wanted = (prompt_manifest.get("defaults") or {}).get("catalog_id")
    if wanted and wanted not in ids:
        add(findings, "error", "nim:catalog", f"defaults.catalog_id '{wanted}' not in catalog")
    elif wanted:
        add(findings, "ok", "nim:catalog:default", f"{wanted} registered")

    env_example = root / "nim" / ".env.example"
    if env_example.is_file():
        for line in env_example.read_text(encoding="utf-8").splitlines():
            if line.startswith("NVIDIA_API_KEY=") and line.strip() != "NVIDIA_API_KEY=":
                val = line.split("=", 1)[1].strip()
                if val.startswith("nvapi-"):
                    add(findings, "error", "nim:secrets", ".env.example contains an API key — remove it")

    env_path = root / "nim" / ".env"
    if env_path.is_file():
        env_text = env_path.read_text(encoding="utf-8")
        key = ""
        for line in env_text.splitlines():
            if line.startswith("NVIDIA_API_KEY="):
                key = line.split("=", 1)[1].strip()
        if key:
            add(findings, "ok", "nim:env", "NVIDIA_API_KEY set in nim/.env")
        else:
            add(findings, "warn", "nim:env", "nim/.env exists but NVIDIA_API_KEY is empty")
    else:
        add(findings, "warn", "nim:env", "nim/.env missing — AI runs need cp nim/.env.example nim/.env")

    if "meta/llama-3.1-8b-instruct" in models:
        add(findings, "ok", "nim:model", "llama-3.1-8b-instruct in catalog")


def validate_lab_config(findings: list[Finding], root: Path) -> None:
    path = root / "security" / "lab-config.yaml"
    if not check_file_exists(findings, path, "lab-config"):
        return
    text = path.read_text(encoding="utf-8")
    if "lab_mode:" in text and "paths:" in text:
        add(findings, "ok", "lab-config", "paths and lab_mode present")
    else:
        add(findings, "warn", "lab-config", "expected paths and lab_mode keys")


def validate_scripts(findings: list[Finding], root: Path) -> None:
    executables = [
        "scripts/simulate-attack.sh",
        "scripts/simulate-adversary-attack.sh",
        "scripts/check-hook.sh",
        "scripts/hook-status.sh",
        "scripts/sync-hooks.sh",
        "scripts/simulate-prompt-attack.sh",
        "scripts/check-prompt-attack.sh",
        "scripts/nim-status.sh",
        "scripts/lab-hook-trigger.sh",
        "scripts/smoke-test.sh",
        "scripts/lab-mode.sh",
        "scripts/run-all-prompt-attacks.sh",
        "scripts/run-all-adversary.sh",
        "scripts/finish-lab-exercises.sh",
        "scripts/run-lab-setup.sh",
        "scripts/run-all-lab-attacks.sh",
        ".cursor/hooks/log-access.sh",
        ".cursor/hooks/heartbeat.sh",
        ".cursor/hooks/notify-terminal.sh",
    ]
    for rel in executables:
        check_executable(findings, root / rel, f"executable:{rel}")

    for rel in (
        "scripts/lib/manifest.py",
        "scripts/lib/nim_client.py",
        "scripts/lib/shell_detector.py",
        "scripts/lib/lab_config.py",
        "scripts/lib/lab_runner.py",
    ):
        path = root / rel
        if path.is_file():
            add(findings, "ok", "lib", f"found {rel}")
        else:
            add(findings, "error", "lib", f"missing {rel}")


def validate_baselines(findings: list[Finding], root: Path) -> None:
    fake = root / "security" / "baselines" / "fake-credentials.txt"
    if fake.is_file() and fake.read_text(encoding="utf-8").strip():
        add(findings, "ok", "baselines", "fake-credentials.txt present")
    else:
        add(findings, "warn", "baselines", "fake-credentials.txt missing or empty")


def run_validation(root: Path | None = None) -> tuple[list[Finding], int]:
    root = root or repo_root()
    findings: list[Finding] = []

    shell_manifest = validate_shell_manifest(findings, root)
    prompt_manifest = validate_prompt_manifest(findings, root)
    validate_hooks_sync(findings, root, shell_manifest)
    validate_nim(findings, root, prompt_manifest)
    validate_lab_config(findings, root)
    validate_scripts(findings, root)
    validate_baselines(findings, root)

    errors = sum(1 for f in findings if f.level == "error")
    warns = sum(1 for f in findings if f.level == "warn")
    if errors:
        exit_code = 2
    elif warns:
        exit_code = 1
    else:
        exit_code = 0
    return findings, exit_code


def main() -> int:
    json_mode = "--json" in sys.argv
    root = repo_root()
    findings, exit_code = run_validation(root)

    if json_mode:
        print(
            json.dumps(
                {
                    "status": "ok" if exit_code == 0 else ("warn" if exit_code == 1 else "error"),
                    "exit_code": exit_code,
                    "findings": [
                        {"level": f.level, "check": f.check, "message": f.message}
                        for f in findings
                    ],
                },
                indent=2,
            )
        )
    else:
        errors = warns = oks = 0
        for f in findings:
            if f.level == "error":
                prefix = "✗"
                errors += 1
            elif f.level == "warn":
                prefix = "○"
                warns += 1
            else:
                prefix = "✓"
                oks += 1
            print(f"{prefix} [{f.check}] {f.message}")
        print()
        print(f"Summary: {oks} ok, {warns} warn, {errors} error")
        if exit_code == 0:
            print("Lab validation passed.")
        elif exit_code == 1:
            print("Lab validation passed with warnings.")
        else:
            print("Lab validation failed.", file=sys.stderr)

    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())
