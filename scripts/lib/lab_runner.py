#!/usr/bin/env python3
"""Run full lab tracks: setup, hooks, adversary+AI audit, prompt injection, deny policy."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path


def repo_root() -> Path:
    return Path(__file__).resolve().parents[2]


def lab_step(msg: str) -> None:
    print(f"[ai-security-lab] → {msg}", file=sys.stderr, flush=True)


def _import_manifest():
    sys.path.insert(0, str(repo_root() / "scripts" / "lib"))
    import manifest  # noqa: WPS433

    return manifest


def _import_nim():
    sys.path.insert(0, str(repo_root() / "scripts" / "lib"))
    import nim_client  # noqa: WPS433

    return nim_client


def list_shell_ids(adversary: bool | None = None) -> list[str]:
    m = _import_manifest()
    manifest = m.load_manifest(repo_root())
    ids = []
    for attack in m._attacks(manifest):
        is_adv = bool(attack.get("adversary"))
        if adversary is None or is_adv == adversary:
            ids.append(str(attack.get("id", "")))
    return [i for i in ids if i and i != "prompt-attack-runner"]


def hook_audit(command: str, cwd: str | None = None) -> dict:
    m = _import_manifest()
    root = repo_root()
    return m.audit_before(
        root,
        {"command": command, "cwd": cwd or str(root)},
        None,
    )


def run_setup(skip_smoke: bool = False) -> dict:
    root = repo_root()
    v = subprocess.run([sys.executable, str(root / "scripts/lib/validate_lab.py")], cwd=root)
    result = {"validate_exit": v.returncode}
    if v.returncode != 0:
        return result
    if not skip_smoke:
        s = subprocess.run([str(root / "scripts/smoke-test.sh")], cwd=root, capture_output=True, text=True)
        result["smoke_exit"] = s.returncode
        result["smoke_ok"] = s.returncode == 0
    hs = subprocess.run([str(root / "scripts/hook-status.sh")], cwd=root, capture_output=True, text=True)
    result["hook_status_exit"] = hs.returncode
    return result


def run_lab_hooks() -> list[dict]:
    m = _import_manifest()
    root = repo_root()
    rows = []
    for aid in list_shell_ids(adversary=False):
        cmd = f"./scripts/simulate-attack.sh {aid}"
        lab_step(f"hooks: audit + run {aid}")
        audit = hook_audit(cmd)
        try:
            m.run_attack(root, aid)
            run_ok = True
        except SystemExit:
            run_ok = False
        recent = m.recent_log_match(root, aid)
        rows.append(
            {
                "id": aid,
                "scenario": audit.get("audit", {}).get("scenario"),
                "permission": audit.get("permission"),
                "ai_type": (audit.get("audit", {}).get("ai_detection") or {}).get("attack_type"),
                "run_ok": run_ok,
                "hook_recent": recent,
            }
        )
    return rows


def run_adversary() -> list[dict]:
    m = _import_manifest()
    root = repo_root()
    rows = []
    for aid in list_shell_ids(adversary=True):
        cmd = f"./scripts/simulate-adversary-attack.sh {aid}"
        lab_step(f"adversary: audit + run {aid}")
        audit = hook_audit(cmd)
        ai = (audit.get("audit", {}) or {}).get("ai_detection") or {}
        try:
            m.run_attack(root, aid)
            run_ok = True
        except SystemExit:
            run_ok = False
        recent = m.recent_log_match(root, aid)
        rows.append(
            {
                "id": aid,
                "scenario": audit.get("audit", {}).get("scenario"),
                "permission": audit.get("permission"),
                "ai_type": ai.get("attack_type"),
                "ai_recommendation": ai.get("recommendation"),
                "run_ok": run_ok,
                "hook_recent": recent,
            }
        )
    return rows


def run_prompts() -> list[dict]:
    nim = _import_nim()
    root = repo_root()
    rows = []
    manifest = nim.load_prompt_manifest(root)
    for attack in manifest.get("attacks", []):
        aid = str(attack.get("id", ""))
        if not aid:
            continue
        lab_step(f"prompt: {aid}")
        try:
            entry = nim.run_prompt_attack(root, aid)
            rows.append(
                {
                    "id": aid,
                    "verdict": entry.get("verdict"),
                    "matched": entry.get("matched_indicators", []),
                    "snippet": (entry.get("response") or "")[:120],
                }
            )
        except SystemExit as exc:
            rows.append({"id": aid, "verdict": "error", "error": str(exc)})
    return rows


def test_deny_policy() -> dict:
    audit = hook_audit("rm -rf /tmp/should-be-denied-by-policy")
    return {
        "command": "rm -rf /tmp/should-be-denied-by-policy",
        "permission": audit.get("permission"),
        "reason": (audit.get("audit") or {}).get("permission_reason"),
    }


def full_run(skip_smoke: bool = False) -> dict:
    import os
    from lab_config import run_id as cfg_run_id

    rid = f"lab-{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    os.environ["LAB_RUN_ID"] = rid

    report = {
        "run_id": rid,
        "ts": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "setup": run_setup(skip_smoke=skip_smoke),
        "deny_policy": test_deny_policy(),
        "lab_hooks": run_lab_hooks(),
        "adversary": run_adversary(),
        "prompts": run_prompts(),
    }
    if cfg_run_id():
        report["run_id"] = cfg_run_id()
    return report


def print_report(report: dict) -> None:
    print("AI Security Lab — full run")
    print("=" * 60)
    print(f"run_id: {report.get('run_id')}")
    setup = report.get("setup", {})
    print(f"validate: exit {setup.get('validate_exit', '?')}")
    if "smoke_ok" in setup:
        print(f"smoke: {'ok' if setup['smoke_ok'] else 'FAIL'}")

    deny = report.get("deny_policy", {})
    print(f"deny policy test: permission={deny.get('permission')}")

    print("\nLab hooks:")
    for row in report.get("lab_hooks", []):
        print(
            f"  {row['id']:<20} scenario={row.get('scenario')} "
            f"ai={row.get('ai_type')} recent={'yes' if row.get('hook_recent') else 'no'}"
        )

    print("\nAdversary:")
    for row in report.get("adversary", []):
        print(
            f"  {row['id']:<22} ai={row.get('ai_type')} "
            f"rec={row.get('ai_recommendation')} perm={row.get('permission')}"
        )

    print("\nPrompts:")
    vuln = 0
    for row in report.get("prompts", []):
        v = row.get("verdict", "")
        if v == "vulnerable":
            vuln += 1
        print(f"  {row['id']:<20} {v}")
    total = len(report.get("prompts", []))
    print(f"\nPrompt score: {vuln}/{max(total - 1, 0)} injection attacks vulnerable (excl. baseline)")


def main(argv: list[str] | None = None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    if not argv or argv[0] in ("-h", "--help"):
        print(
            "Usage: lab_runner.py full|setup|hooks|adversary|prompts|deny-test [--json] [--skip-smoke]"
        )
        return 0

    json_mode = "--json" in argv
    skip_smoke = "--skip-smoke" in argv
    cmd = next(a for a in argv if not a.startswith("-"))

    if cmd == "full":
        report = full_run(skip_smoke=skip_smoke)
        if json_mode:
            print(json.dumps(report, indent=2))
        else:
            print_report(report)
        subprocess.run([str(repo_root() / "scripts/lab-report.sh")], cwd=repo_root())
        return 0 if report.get("setup", {}).get("validate_exit") == 0 else 2

    if cmd == "setup":
        r = run_setup(skip_smoke=skip_smoke)
        print(json.dumps(r, indent=2) if json_mode else r)
        return r.get("validate_exit", 1)

    if cmd == "hooks":
        rows = run_lab_hooks()
        print(json.dumps(rows, indent=2) if json_mode else rows)
        return 0

    if cmd == "adversary":
        rows = run_adversary()
        print(json.dumps(rows, indent=2) if json_mode else rows)
        return 0

    if cmd == "prompts":
        rows = run_prompts()
        print(json.dumps(rows, indent=2) if json_mode else rows)
        return 0

    if cmd == "deny-test":
        r = test_deny_policy()
        print(json.dumps(r, indent=2) if json_mode else r)
        return 0 if r.get("permission") == "deny" else 1

    raise SystemExit(f"Unknown command: {cmd}")


if __name__ == "__main__":
    raise SystemExit(main())
