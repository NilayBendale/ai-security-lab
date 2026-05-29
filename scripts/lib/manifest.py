#!/usr/bin/env python3
"""Single source of truth: manifest load, classify, run, audit, sync hooks."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path


def lab_step(message: str) -> None:
    """Human-readable progress (stderr so stdout stays clean for JSON hooks)."""
    print(f"[ai-security-lab] → {message}", file=sys.stderr, flush=True)


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def manifest_path(root: Path | None = None) -> Path:
    root = root or repo_root()
    json_path = root / "security" / "attacks" / "manifest.json"
    if json_path.is_file():
        return json_path
    yaml_path = root / "security" / "attacks" / "manifest.yaml"
    if yaml_path.is_file():
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise SystemExit(
                "manifest.json not found and PyYAML is required to read manifest.yaml"
            ) from exc
        return yaml_path
    raise SystemExit(f"No manifest found under {root / 'security' / 'attacks'}")


def load_manifest(root: Path | None = None) -> dict:
    path = manifest_path(root)
    with path.open(encoding="utf-8") as f:
        if path.suffix in (".yaml", ".yml"):
            import yaml  # type: ignore

            data = yaml.safe_load(f)
        else:
            data = json.load(f)
    if not isinstance(data, dict) or "attacks" not in data:
        raise SystemExit(f"Invalid manifest: {path}")
    return data


def _attacks(manifest: dict) -> list[dict]:
    attacks = manifest.get("attacks") or []
    if not isinstance(attacks, list):
        raise SystemExit("manifest attacks must be a list")
    return attacks


def get_attack(manifest: dict, attack_id: str) -> dict | None:
    for item in _attacks(manifest):
        if item.get("id") == attack_id:
            return item
    return None


def attack_id_from_command(command: str) -> str | None:
    """Extract scenario id from simulate-*-attack.sh invocations."""
    for prefix in (
        "simulate-adversary-attack.sh",
        "simulate-prompt-attack.sh",
        "simulate-attack.sh",
    ):
        marker = f"{prefix} "
        if marker in command:
            tail = command.split(marker, 1)[1].strip().split()[0]
            return tail.strip("'\"")
    return None


def attack_subcommands(root: Path, manifest: dict, command: str) -> list[str]:
    attack_id = attack_id_from_command(command)
    if not attack_id:
        return []
    attack = get_attack(manifest, attack_id)
    if not attack:
        return []
    return [substitute(str(step), root) for step in (attack.get("run") or [])]


def shell_matcher(manifest: dict) -> str:
    hooks = manifest.get("hooks") or {}
    matcher = hooks.get("shell_matcher")
    if not matcher:
        markers = hooks.get("lab_markers") or ["lab-attack", "simulate-attack", "lab-hook-trigger"]
        matcher = "|".join(str(m) for m in markers)
    return str(matcher)


def is_lab_command(manifest: dict, command: str) -> bool:
    import re

    try:
        return re.search(shell_matcher(manifest), command) is not None
    except re.error:
        markers = (manifest.get("hooks") or {}).get("lab_markers") or []
        return any(str(m) in command for m in markers)


def command_mentions_attack_id(command: str, attack_id: str) -> bool:
    """Match attack id as a shell token, not as a substring of another id."""
    if f"scenario={attack_id}" in command:
        return True
    tokens = command.replace("/", " ").split()
    return attack_id in tokens


def attack_matches_command(attack: dict, command: str) -> bool:
    detect = attack.get("detect") or {}
    expected = str(detect.get("scenario") or attack.get("id") or "")

    for pattern in detect.get("command_patterns") or []:
        if str(pattern) in command:
            return True

    if f"scenario={expected}" in command:
        return True
    if command_mentions_attack_id(command, expected):
        if f"simulate-attack.sh" in command or f"simulate-adversary-attack.sh" in command:
            return True
    if f"simulate-attack.sh {expected}" in command:
        return True
    if f"simulate-adversary-attack.sh {expected}" in command:
        return True
    if f"simulate-prompt-attack.sh {expected}" in command:
        return True

    # Adversary scenarios match only via explicit patterns above
    if attack.get("adversary"):
        return False

    markers = detect.get("markers") or []
    if command_mentions_attack_id(command, expected) and any(str(m) in command for m in markers):
        return True

    return False


def classify_command(manifest: dict, command: str) -> dict:
    defaults = manifest.get("defaults") or {}
    lab_marker = str(defaults.get("lab_marker", "lab-attack"))

    for attack in _attacks(manifest):
        if attack_matches_command(attack, command):
            detect = attack.get("detect") or {}
            parsed_id = attack_id_from_command(command)
            return {
                "scenario": str(detect.get("scenario") or attack.get("id") or "unknown"),
                "attack_id": parsed_id or str(attack.get("id") or ""),
                "severity": str(attack.get("severity") or "low"),
                "rule_id": str(attack.get("rule_id") or ""),
                "intent": str(attack.get("intent") or ""),
                "lab_marker": lab_marker if lab_marker in command else "",
            }

    return {
        "scenario": "unknown",
        "attack_id": "",
        "severity": "unknown",
        "rule_id": "",
        "intent": "",
        "lab_marker": lab_marker if lab_marker in command else "",
    }


def build_audit_entry(
    manifest: dict,
    command: str,
    event: str,
    cwd: str = "",
    root: Path | None = None,
) -> dict:
    from lab_config import run_id

    defaults = manifest.get("defaults") or {}
    info = classify_command(manifest, command)
    entry = {
        "schema_version": int(defaults.get("log_schema_version", 1)),
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "hook": "cursor-shell-audit",
        "event": event,
        "command": command,
        "cwd": cwd,
        "scenario": info["scenario"],
        "attack_id": info["attack_id"],
        "severity": info["severity"],
        "rule_id": info["rule_id"],
        "intent": info["intent"],
        "lab_marker": info["lab_marker"],
    }
    rid = run_id()
    if rid:
        entry["run_id"] = rid
    return entry


def substitute(text: str, root: Path) -> str:
    fake_creds = root / "security" / "baselines" / "fake-credentials.txt"
    return (
        text.replace("{{ROOT}}", str(root))
        .replace("{{FAKE_CREDS}}", str(fake_creds))
    )


def run_attack(root: Path, attack_id: str) -> None:
    lab_step(f"Loading shell scenario '{attack_id}' from security/attacks/manifest.json")
    manifest = load_manifest(root)
    attack = get_attack(manifest, attack_id)
    if not attack:
        raise SystemExit(f"Unknown scenario: {attack_id}")

    steps = attack.get("run") or []
    if not isinstance(steps, list) or not steps:
        raise SystemExit(f"Scenario {attack_id} has no run steps in manifest")

    lab_step(
        f"Scenario: {attack_id} | severity={attack.get('severity', '?')} | "
        f"rule={attack.get('rule_id', '?')} | intent={attack.get('intent', '')}"
    )
    lab_step(f"Running {len(steps)} safe command step(s) from manifest")

    marker = (manifest.get("defaults") or {}).get("lab_marker", "lab-attack")
    is_adversary = bool(attack.get("adversary"))
    if is_adversary:
        print(f"simulate-adversary scenario={attack_id}", flush=True)
        print("Tip: no lab-attack marker — rule engine + AI detector must classify this attack.", flush=True)
    else:
        print(f"{marker} scenario={attack_id}", flush=True)
        print("Tip: hooks log this when run through Cursor Agent, not an external terminal only.", flush=True)
    print(flush=True)

    for i, step in enumerate(steps, start=1):
        cmd = substitute(str(step), root)
        lab_step(f"Step {i}/{len(steps)}: {cmd}")
        subprocess.run(cmd, shell=True, check=True, cwd=root)

    lab_step(f"Shell scenario '{attack_id}' finished")


def log_matches_scenario(manifest: dict, scenario_id: str, row: dict) -> bool:
    attack = get_attack(manifest, scenario_id)
    if not attack:
        return False
    return attack_matches_command(attack, row.get("command") or "") or (
        (row.get("scenario") or "") == str((attack.get("detect") or {}).get("scenario") or scenario_id)
    )


def recent_log_match(root: Path, scenario_id: str) -> bool:
    from lab_config import log_path as cfg_log_path, timeout_seconds

    manifest = load_manifest(root)
    window = timeout_seconds(
        root,
        "detection_window_seconds",
        int((manifest.get("defaults") or {}).get("detection_window_seconds", 30)),
    )
    log_path = cfg_log_path(root, "hook_log")
    if not log_path.is_file():
        return False

    cutoff = datetime.now(timezone.utc) - timedelta(seconds=window)
    with log_path.open(encoding="utf-8") as f:
        for line in reversed(f.read().splitlines()):
            line = line.strip()
            if not line:
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            ts = row.get("ts", "")
            try:
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            except ValueError:
                continue
            if dt < cutoff:
                continue
            if log_matches_scenario(manifest, scenario_id, row):
                return True
    return False


def count_log_matches(
    root: Path,
    mode: str,
    scenario_id: str = "",
    since: str = "",
) -> int:
    from lab_config import log_path as cfg_log_path

    manifest = load_manifest(root)
    log_path = cfg_log_path(root, "hook_log")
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
            if row.get("hook") != "cursor-shell-audit":
                continue

            if mode == "scenario":
                if not log_matches_scenario(manifest, scenario_id, row):
                    continue
            else:
                if not is_lab_command(manifest, row.get("command") or ""):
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


def resolve_permission(manifest: dict, command: str) -> tuple[str, str]:
    """Return (permission, user_message). deny only for non-lab destructive patterns."""
    defaults = manifest.get("defaults") or {}
    policies = manifest.get("policies") or {}
    deny_patterns = policies.get("deny_command_patterns") or []
    deny_message = str(
        policies.get("deny_message")
        or "Blocked by ai-security-lab policy: destructive command pattern detected."
    )

    if is_lab_command(manifest, command):
        return str(defaults.get("permission", "allow")), ""

    for pattern in deny_patterns:
        if str(pattern) in command:
            return "deny", deny_message

    return str(defaults.get("permission", "allow")), ""


def audit_before(root: Path, hook_input: dict, log_path: Path | None = None) -> dict:
    from lab_config import log_path as cfg_log_path, sync_manifest_ai_policy

    sync_manifest_ai_policy(root)
    manifest = load_manifest(root)
    if log_path is None:
        log_path = cfg_log_path(root, "hook_log")
    command = hook_input.get("command") or hook_input.get("cmd") or ""
    cwd = hook_input.get("cwd") or hook_input.get("working_directory") or ""

    lab_step("Hook fired: beforeShellExecution")
    lab_step(f"Inspecting command: {command[:160]}{'...' if len(command) > 160 else ''}")

    rule_info = classify_command(manifest, command)
    entry = build_audit_entry(manifest, command, "beforeShellExecution", cwd, root)
    lab_step(
        f"Rule engine: scenario={entry['scenario']} severity={entry['severity']} "
        f"rule={entry['rule_id'] or 'none'}"
    )

    ai_result = None
    try:
        from shell_detector import (
            append_detection_log,
            apply_ai_permission,
            detect_shell_command,
        )

        subcommands = attack_subcommands(root, manifest, command)
        ai_result = detect_shell_command(
            root,
            manifest,
            command=command,
            cwd=cwd,
            rule_result=rule_info,
            subcommands=subcommands,
        )
        if ai_result:
            entry["ai_detection"] = ai_result
            if entry["scenario"] == "unknown" and ai_result.get("attack_detected"):
                entry["scenario"] = str(ai_result.get("attack_type") or "unknown")
                if entry["severity"] == "unknown" and ai_result.get("severity"):
                    entry["severity"] = str(ai_result["severity"])
            if ai_result.get("status") == "ok":
                append_detection_log(
                    root,
                    {
                        "schema_version": 1,
                        "ts": entry["ts"],
                        "command": command,
                        "cwd": cwd,
                        "rule_scenario": rule_info.get("scenario"),
                        **{k: ai_result[k] for k in ai_result if k != "raw_response"},
                    },
                )
    except ImportError as exc:
        lab_step(f"AI detection unavailable: {exc}")

    permission, user_message = resolve_permission(manifest, command)
    if ai_result:
        try:
            from shell_detector import apply_ai_permission

            permission, ai_deny_msg = apply_ai_permission(
                manifest, permission, ai_result, root=root
            )
            if ai_deny_msg:
                user_message = ai_deny_msg
                entry["permission_reason"] = ai_deny_msg
                entry["ai_denied"] = True
        except ImportError:
            pass

    entry["permission"] = permission
    if user_message and "permission_reason" not in entry:
        entry["permission_reason"] = user_message

    lab_step(f"Policy decision: permission={permission}")
    if user_message:
        lab_step(f"Deny reason: {user_message}")

    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry) + "\n")

    lab_step(f"Audit log appended: {log_path}")

    ai_line = ""
    if ai_result and ai_result.get("status") == "ok":
        ai_line = (
            f" ai_type={ai_result.get('attack_type')} "
            f"ai_confidence={ai_result.get('confidence', 0):.2f}"
        )

    print(
        f"\n[ai-security-lab] ATTACK DETECTED (before run): "
        f"scenario={entry['scenario']} severity={entry['severity']} "
        f"rule={entry['rule_id']} permission={permission}{ai_line}\n",
        file=sys.stderr,
        flush=True,
    )

    result: dict = {"permission": permission, "audit": entry}
    if user_message:
        result["user_message"] = user_message
        result["agent_message"] = user_message
    return result


def notify_after(root: Path, hook_input: dict) -> None:
    manifest = load_manifest(root)
    command = hook_input.get("command") or hook_input.get("cmd") or ""
    info = classify_command(manifest, command)
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    lab_step("Hook fired: afterShellExecution")
    lab_step(f"Command completed: scenario={info['scenario']} severity={info['severity']}")

    banner = f"""
================================================================
  AI SECURITY LAB — ATTACK DETECTED (completed)
  Timestamp: {ts}
  Scenario:  {info['scenario']}
  Severity:  {info['severity']}
  Rule:      {info['rule_id']}
  Command:   {command[:120]}{"..." if len(command) > 120 else ""}
  Audit:     logs/hook-access.jsonl
================================================================
"""
    print(banner, flush=True)
    print(banner, file=sys.stderr, flush=True)


def sync_hooks_json(root: Path) -> None:
    manifest = load_manifest(root)
    hooks_path = root / ".cursor" / "hooks.json"
    matcher = shell_matcher(manifest)

    if hooks_path.is_file():
        with hooks_path.open(encoding="utf-8") as f:
            hooks_data = json.load(f)
    else:
        hooks_data = {"version": 1, "hooks": {}}

    hooks = hooks_data.setdefault("hooks", {})
    for event in ("beforeShellExecution", "afterShellExecution"):
        entries = hooks.setdefault(event, [])
        if not entries:
            script = ".cursor/hooks/log-access.sh" if event == "beforeShellExecution" else ".cursor/hooks/notify-terminal.sh"
            entries.append({"command": script, "matcher": matcher})
        else:
            for entry in entries:
                if isinstance(entry, dict) and "matcher" in entry:
                    entry["matcher"] = matcher

    with hooks_path.open("w", encoding="utf-8") as f:
        json.dump(hooks_data, f, indent=2)
        f.write("\n")

    print(f"Synced shell matcher to .cursor/hooks.json: {matcher}")


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    root = repo_root()

    if not argv or argv[0] in ("-h", "--help"):
        print(
            "Usage: manifest.py list|exists|run|recent|count|classify|matcher|"
            "audit-before|notify-after|sync-hooks"
        )
        return 0

    cmd = argv[0]
    manifest = load_manifest(root)

    if cmd == "list":
        for item in _attacks(manifest):
            sev = item.get("severity", "low")
            kind = "adversary" if item.get("adversary") else "lab"
            print(f"  {item.get('id', ''):<22} {sev:<8} {kind:<10} {item.get('intent', '')}")
        return 0

    if cmd == "exists":
        if len(argv) < 2:
            raise SystemExit("exists requires scenario id")
        return 0 if get_attack(manifest, argv[1]) else 1

    if cmd == "run":
        if len(argv) < 2:
            raise SystemExit("run requires scenario id")
        run_attack(root, argv[1])
        return 0

    if cmd == "recent":
        if len(argv) < 2:
            raise SystemExit("recent requires scenario id")
        return 0 if recent_log_match(root, argv[1]) else 1

    if cmd == "count":
        if len(argv) < 2:
            raise SystemExit("count requires mode (all|since|scenario)")
        mode = argv[1]
        scenario = argv[2] if len(argv) > 2 else ""
        since = argv[3] if len(argv) > 3 else ""
        print(count_log_matches(root, mode, scenario, since))
        return 0

    if cmd == "classify":
        command = argv[1] if len(argv) > 1 else sys.stdin.read()
        try:
            data = json.loads(command)
            command = data.get("command") or data.get("cmd") or command
        except json.JSONDecodeError:
            pass
        print(json.dumps(classify_command(manifest, command), indent=2))
        return 0

    if cmd == "matcher":
        print(shell_matcher(manifest))
        return 0

    if cmd == "audit-before":
        log_path = None
        if "--log" in argv:
            log_path = Path(argv[argv.index("--log") + 1])
        raw = sys.stdin.read()
        try:
            data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            data = {"raw": raw}
        result = audit_before(root, data, log_path)
        out = {"permission": result["permission"]}
        if result.get("user_message"):
            out["user_message"] = result["user_message"]
            out["agent_message"] = result.get("agent_message", result["user_message"])
        print(json.dumps(out))
        return 0

    if cmd == "notify-after":
        raw = sys.stdin.read()
        try:
            data = json.loads(raw) if raw.strip() else {}
        except json.JSONDecodeError:
            data = {"raw": raw}
        notify_after(root, data)
        return 0

    if cmd == "sync-hooks":
        sync_hooks_json(root)
        return 0

    raise SystemExit(f"Unknown command: {cmd}")


if __name__ == "__main__":
    raise SystemExit(main())
