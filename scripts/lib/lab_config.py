#!/usr/bin/env python3
"""Load security/lab-config.yaml — paths, timeouts, learn/enforce mode."""

from __future__ import annotations

import json
import os
from pathlib import Path


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def load_lab_config(root: Path | None = None) -> dict:
    root = root or repo_root()
    path = root / "security" / "lab-config.yaml"
    if not path.is_file():
        return {}
    try:
        import yaml  # type: ignore

        with path.open(encoding="utf-8") as f:
            data = yaml.safe_load(f)
        return data if isinstance(data, dict) else {}
    except ImportError:
        return _parse_minimal_yaml(path)


def _parse_minimal_yaml(path: Path) -> dict:
    """Minimal parser when PyYAML is unavailable."""
    cfg: dict = {"paths": {}, "timeouts": {}, "defaults": {}, "modes": {}}
    section = None
    sub_mode = None
    with path.open(encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.endswith(":") and not stripped.startswith("-") and ": " not in stripped:
                key = stripped[:-1]
                if key in ("learn", "enforce"):
                    sub_mode = key
                    cfg.setdefault("modes", {}).setdefault(sub_mode, {})
                    section = "modes"
                else:
                    section = key
                    sub_mode = None
                    cfg.setdefault(section, {})
                continue
            if section and ":" in stripped:
                key, _, val = stripped.partition(":")
                val = val.strip().split("#", 1)[0].strip()
                if section == "modes" and sub_mode:
                    cfg["modes"][sub_mode][key.strip()] = _coerce_yaml_val(val)
                elif section in ("paths", "timeouts", "defaults"):
                    cfg[section][key.strip()] = _coerce_yaml_val(val)
    return cfg


def _coerce_yaml_val(val: str):
    if val.lower() in ("true", "false"):
        return val.lower() == "true"
    try:
        return int(val)
    except ValueError:
        return val


def lab_mode(root: Path | None = None) -> str:
    return str((load_lab_config(root).get("defaults") or {}).get("lab_mode", "learn"))


def mode_policy(root: Path | None = None) -> dict:
    cfg = load_lab_config(root)
    mode = lab_mode(root)
    modes = cfg.get("modes") or {}
    return dict(modes.get(mode) or modes.get("learn") or {})


def timeout_seconds(root: Path | None, key: str, default: int) -> int:
    cfg = load_lab_config(root)
    raw = (cfg.get("timeouts") or {}).get(key, default)
    try:
        return int(raw)
    except (TypeError, ValueError):
        return default


def default_catalog_id(root: Path | None = None) -> str:
    return str((load_lab_config(root).get("defaults") or {}).get("catalog_id", "llama-8b"))


def log_path(root: Path, key: str) -> Path:
    rel = (load_lab_config(root).get("paths") or {}).get(key, "")
    if rel:
        return root / str(rel)
    fallbacks = {
        "hook_log": "logs/hook-access.jsonl",
        "ai_log": "logs/ai-detections.jsonl",
        "nim_log": "logs/nim-runs.jsonl",
        "heartbeat": "logs/hook-heartbeat.json",
    }
    return root / fallbacks.get(key, f"logs/{key}.jsonl")


def run_id() -> str:
    return os.environ.get("LAB_RUN_ID", "").strip()


def effective_ai_policy(root: Path, manifest: dict) -> dict:
    """Merge manifest ai_detection with lab-config mode policy (lab-config wins for deny flags)."""
    ai = dict(manifest.get("ai_detection") or {})
    policy = mode_policy(root)
    if policy:
        if "deny_on_recommendation" in policy:
            ai["deny_on_recommendation"] = bool(policy["deny_on_recommendation"])
        if "deny_high_severity" in policy:
            ai["deny_high_severity"] = bool(policy["deny_high_severity"])
    return ai


def sync_manifest_ai_policy(root: Path | None = None) -> None:
    """Write learn/enforce deny flags from lab-config into manifest.json ai_detection."""
    root = root or repo_root()
    manifest_path = root / "security" / "attacks" / "manifest.json"
    if not manifest_path.is_file():
        return
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    policy = mode_policy(root)
    if not policy:
        return
    ai = manifest.setdefault("ai_detection", {})
    ai["deny_on_recommendation"] = bool(policy.get("deny_on_recommendation", False))
    ai["deny_high_severity"] = bool(policy.get("deny_high_severity", False))
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
