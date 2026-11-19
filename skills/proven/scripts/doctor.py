#!/usr/bin/env python3
"""Thin CLI wrapper -> `proven doctor`."""
import argparse
import json
import sys
from _rust_bridge import run_proven


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Audit Code/Spec/Skill/Test graph drift, conflicts, or migrate/archive orphan symbols via Proven CLI"
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="audit",
        choices=["audit", "migrate", "archive"],
        help="Doctor subcommand (default: audit)",
    )
    parser.add_argument("--schema", action="store_true")
    args, unknown = parser.parse_known_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "doctor",
                    "engine": "proven",
                    "args": [
                        "audit|migrate|archive",
                        "--fix",
                        "--from",
                        "--to",
                        "--target",
                        "--reason",
                        "--path",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    return run_proven(["doctor", args.action, *unknown])


if __name__ == "__main__":
    sys.exit(main())
