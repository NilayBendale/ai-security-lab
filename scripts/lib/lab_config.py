#!/usr/bin/env python3
"""Load security/lab-config.yaml — paths, timeouts, learn/enforce mode."""

from __future__ import annotations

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
    with path.open(encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if stripped.endswith(":") and not stripped.startswith("-"):
                section = stripped[:-1]
                cfg.setdefault(section, {})
                continue
            if section and ":" in stripped:
                key, _, val = stripped.partition(":")
                val = val.strip().split("#", 1)[0].strip()
                if section in ("paths", "timeouts", "defaults"):
                    cfg[section][key.strip()] = val
                elif section == "modes":
                    pass
    return cfg


def lab_mode(root: Path | None = None) -> str:
    return str((load_lab_config(root).get("defaults") or {}).get("lab_mode", "learn"))


def mode_policy(root: Path | None = None) -> dict:
    cfg = load_lab_config(root)
    mode = lab_mode(root)
    modes = cfg.get("modes") or {}
    return dict(modes.get(mode) or modes.get("learn") or {})


def path_key(root: Path, key: str) -> Path:
    rel = (load_lab_config(root).get("paths") or {}).get(key, "")
    return root / str(rel) if rel else root / "logs" / f"{key}.jsonl"
