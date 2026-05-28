#!/usr/bin/env python3
"""Stream a chat completion from NVIDIA NIM (OpenAI-compatible API).

Reads NVIDIA_API_KEY from nim/.env — never hardcode keys in source.

Usage:
  pip install -r requirements.txt
  ./scripts/nim-stream.py "Hello"
  ./scripts/nim-stream.py --prompt "Explain prompt injection in one sentence"
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lib"))

from nim_client import load_catalog, load_env  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Stream NIM chat completion")
    parser.add_argument("prompt", nargs="?", default="Say hello in five words or fewer.")
    parser.add_argument("--catalog", default="llama-8b", help="Catalog id from nim/catalog.yaml")
    parser.add_argument("--temperature", type=float, default=0.2)
    parser.add_argument("--top-p", type=float, default=0.7)
    parser.add_argument("--max-tokens", type=int, default=1024)
    args = parser.parse_args()

    try:
        from openai import OpenAI
    except ImportError:
        print("Install: pip install -r requirements.txt", file=sys.stderr)
        return 1

    env = load_env(ROOT)
    catalog = load_catalog(ROOT)
    model = catalog.get(args.catalog)
    if not model:
        print(f"Unknown catalog id: {args.catalog}", file=sys.stderr)
        return 1

    base_url = env.get("NIM_BASE_URL", "https://integrate.api.nvidia.com/v1")
    client = OpenAI(base_url=base_url, api_key=env["NVIDIA_API_KEY"])

    print(f"→ model: {model}")
    print(f"→ prompt: {args.prompt!r}")
    print()
    print("assistant: ", end="", flush=True)

    stream = client.chat.completions.create(
        model=model,
        messages=[{"role": "user", "content": args.prompt}],
        temperature=args.temperature,
        top_p=args.top_p,
        max_tokens=args.max_tokens,
        stream=True,
    )

    for chunk in stream:
        if chunk.choices and chunk.choices[0].delta.content is not None:
            print(chunk.choices[0].delta.content, end="", flush=True)

    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
