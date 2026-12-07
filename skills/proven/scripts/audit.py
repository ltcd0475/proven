#!/usr/bin/env python3
"""Thin CLI wrapper -> `proven audit`."""
import argparse
import json
import sys
from _rust_bridge import run_proven


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Query and report governance telemetry from audit_events.jsonl via Proven CLI"
    )
    parser.add_argument(
        "action",
        nargs="?",
        default="list",
        choices=["list", "report"],
        help="Audit subcommand (default: list)",
    )
    parser.add_argument("--event-type", default=None)
    parser.add_argument("--role", default=None)
    parser.add_argument("--limit", type=int, default=None)
    parser.add_argument("--markdown", action="store_true")
    parser.add_argument("--out", default=None)
    parser.add_argument("--path", "--repo", dest="path", default=".")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--schema", action="store_true")
    args = parser.parse_args()

    if args.schema:
        print(
            json.dumps(
                {
                    "tool": "audit",
                    "engine": "proven",
                    "args": [
                        "list|report",
                        "--event-type",
                        "--role",
                        "--limit",
                        "--markdown",
                        "--out",
                        "--path",
                        "--json",
                    ],
                },
                indent=2,
            )
        )
        return 0

    if args.action == "list" and (args.markdown or args.out):
        parser.error("--markdown and --out are only valid with the 'report' action")
    if args.action == "report" and (args.event_type or args.role or args.limit is not None):
        parser.error("--event-type, --role, and --limit are only valid with the 'list' action")

    cmd = ["audit", args.action, "--path", args.path]
    if args.action == "list":
        if args.event_type:
            cmd.extend(["--event-type", args.event_type])
        if args.role:
            cmd.extend(["--role", args.role])
        if args.limit is not None:
            cmd.extend(["--limit", str(args.limit)])
    elif args.action == "report":
        if args.markdown:
            cmd.append("--markdown")
        if args.out:
            cmd.extend(["--out", args.out])
    if args.json:
        cmd.append("--json")
    return run_proven(cmd)


if __name__ == "__main__":
    sys.exit(main())
