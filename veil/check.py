"""veil-check "<value>": does this value appear (as an HMAC fingerprint) in the audit log?

Never prints the value or writes it anywhere. Needs the same VEIL_AUDIT_KEY the gateway used.
Exit code 0 = found, 1 = not found, 2 = configuration error.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from dotenv import load_dotenv

from veil.fingerprint import fingerprint


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="veil-check", description=__doc__.splitlines()[0])
    parser.add_argument("value", help="the value to look for (quote it)")
    parser.add_argument("--log", default=None, help="audit log path (default: VEIL_AUDIT_PATH or logs/audit.jsonl)")
    args = parser.parse_args(argv)

    load_dotenv(Path.cwd() / ".env")
    key = os.getenv("VEIL_AUDIT_KEY")
    if not key:
        print("VEIL_AUDIT_KEY is not set (put it in .env).", file=sys.stderr)
        return 2
    path = Path(args.log or os.getenv("VEIL_AUDIT_PATH", "logs/audit.jsonl"))
    if not path.exists():
        print(f"No audit log at {path}.", file=sys.stderr)
        return 2

    target = fingerprint(args.value, key)
    hits = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        types = {f["type"] for f in entry.get("fingerprints", []) if f["hmac"] == target}
        if types:
            hits.append((entry.get("timestamp", "?"), types))
    if not hits:
        print("Not found: this value does not appear in the audit log.")
        return 1
    all_types = sorted(set().union(*(t for _, t in hits)))
    print(f"Found in {len(hits)} audit entries as {', '.join(all_types)}. First: {hits[0][0]}  Last: {hits[-1][0]}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
