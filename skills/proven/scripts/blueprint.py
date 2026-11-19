#!/usr/bin/env python3
"""Thin CLI wrapper -> `proven blueprint`."""
import argparse
import json
import sys
from _rust_bridge import run_proven


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate pre-code blueprint, function-level skill map, and Spec Lock via Proven CLI"
    )
    parser.add_argument("--file", default=None)
    parser.add_argument("--symbol", default=None)
    parser.add_argument("--intent", default="edit")
    parser.add_argument("--spec", default=None)
    parser.add_argument("--path", "--repo", dest="path", default=".")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "blueprint",
                    "engine": "proven",
                    "args": ["--file", "--symbol", "--intent", "--spec", "--path", "--json"],
                },
                indent=2,
            )
        )
        return 0

    if not args.file:
        parser.error("--file is required unless --schema is specified")

    cmd = ["blueprint", "--file", args.file, "--intent", args.intent, "--path", args.path]
    if args.symbol:
        cmd.extend(["--symbol", args.symbol])
    if args.spec:
        cmd.extend(["--spec", args.spec])
    if args.json:
        cmd.append("--json")
    return run_proven(cmd)


if __name__ == "__main__":
    sys.exit(main())
