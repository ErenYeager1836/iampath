"""Command-line interface."""

from __future__ import annotations

import argparse
import sys

from . import __version__
from .graph import AttackGraph
from .model import load
from .report import render_json, render_mermaid, render_sarif, render_text

RENDERERS = {"text": render_text, "json": render_json, "mermaid": render_mermaid}
SEVERITIES = ["low", "medium", "high", "critical"]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iampath",
        description="Find AWS IAM privilege-escalation paths in an account snapshot.",
        epilog="Create a snapshot with: aws iam get-account-authorization-details > account.json",
    )
    p.add_argument("snapshot", help="output of `aws iam get-account-authorization-details`")
    p.add_argument("-f", "--format", choices=[*RENDERERS, "sarif"], default="text")
    p.add_argument("-o", "--output", help="write the report to this file instead of stdout")
    p.add_argument("--from", dest="start", metavar="ARN_OR_NAME",
                   help="only analyse paths starting at this principal")
    p.add_argument("--fail-on", choices=SEVERITIES, metavar="SEVERITY",
                   help="exit 1 if any path is at or above this severity (low|medium|high|critical)")
    p.add_argument("--no-color", action="store_true")
    p.add_argument("--version", action="version", version=f"iampath {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        account = load(args.snapshot)
    except (OSError, ValueError, KeyError) as exc:
        print(f"iampath: cannot load snapshot: {exc}", file=sys.stderr)
        return 2

    start = None
    if args.start:
        match = next((p for p in account.principals
                      if args.start in (p.arn, p.name)), None)
        if match is None:
            print(f"iampath: no user or role named {args.start!r}", file=sys.stderr)
            return 2
        start = match.arn

    graph = AttackGraph(account)
    paths = graph.attack_paths(start)

    if args.format == "text":
        out = render_text(graph, paths, color=False if (args.no_color or args.output) else None)
    elif args.format == "sarif":
        out = render_sarif(graph, paths, source=args.snapshot)
    else:
        out = RENDERERS[args.format](graph, paths)

    if args.output:
        with open(args.output, "w") as fh:
            fh.write(out)
    else:
        sys.stdout.write(out)

    if args.fail_on:
        threshold = SEVERITIES.index(args.fail_on)
        if any(SEVERITIES.index(p.severity) >= threshold for p in paths):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
