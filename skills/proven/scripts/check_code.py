#!/usr/bin/env python3
"""Thin CLI wrapper -> `proven check-code`."""
import argparse
import json
import sys
from _rust_bridge import run_proven


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Run static code guard (<50ms) via Proven CLI"
    )
    parser.add_argument("--files", nargs="+", default=None)
    parser.add_argument("--path", "--repo", dest="path", default=".")
    parser.add_argument("--strict", "--fail-on-error", dest="strict", action="store_true")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "check_code",
                    "engine": "proven",
                    "args": ["--files", "--path", "--strict", "--fail-on-error", "--json"],
                },
                indent=2,
            )
        )
        return 0

    if not args.files:
        parser.error("--files is required unless --schema is specified")

    cmd = ["check-code", "--files", *args.files, "--path", args.path]
    if args.strict:
        cmd.append("--strict")
    if args.json:
        cmd.append("--json")
    return run_proven(cmd)


if __name__ == "__main__":
    sys.exit(main())
