#!/usr/bin/env python3
"""Thin CLI wrapper -> `proven skill`."""
import argparse
import json
import sys
from _rust_bridge import run_proven


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Inspect, show, catalog, add, remove, bind, unbind, sync, and create skills via Proven CLI"
    )
    parser.add_argument(
        "action",
        nargs="?",
        choices=[
            "sync",
            "inspect",
            "route",
            "show",
            "catalog",
            "add",
            "remove",
            "bind",
            "unbind",
            "create",
            "list",
        ],
        help="Skill action to execute",
    )
    parser.add_argument("--schema", action="store_true")
    args, unknown = parser.parse_known_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "route_skills",
                    "engine": "proven",
                    "args": [
                        "sync|inspect|route|show|catalog|add|remove|bind|unbind|create|list",
                        "--file",
                        "--symbol",
                        "--intent",
                        "--query",
                        "--vendor",
                        "--skill",
                        "--target",
                        "--persist",
                        "--reason",
                        "--name",
                        "--rules",
                        "--description",
                        "--path",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if not args.action:
        parser.error("action is required unless --schema is specified")

    return run_proven(["skill", args.action, *unknown])


if __name__ == "__main__":
    sys.exit(main())
