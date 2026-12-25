"""CLI: blast-radius compute --policy P.json --principal X [--format text|json|dot]"""
from __future__ import annotations

import argparse
import html
import json
import sys

from . import BlastReport, compute_blast


def render_text(r: BlastReport) -> str:
    lines = [f"blast-radius: {r.principal} -> {len(r.reachable)} reachable node(s)"]
    for node in r.reachable:
        chain = " -> ".join([r.principal] + [e.dst for e in node.path])
        lines.append(f"  depth={node.depth} {chain}")
    for note in r.notes:
        lines.append(f"note: {note}")
    return "\n".join(lines)


def render_dot(r: BlastReport) -> str:
    edges = []
    for node in r.reachable:
        prev = r.principal
        for e in node.path:
            edges.append(f'  "{html.escape(prev)}" -> "{html.escape(e.dst)}" [label="{html.escape(e.action)}"];')
            prev = e.dst
    body = "\n".join(dict.fromkeys(edges))
    return f'digraph blast {{\n  rankdir=LR;\n  node [shape=box];\n{body}\n}}\n'


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="blast-radius")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--principal", required=True)
    ap.add_argument("--format", choices=("text", "json", "dot"), default="text")
    ap.add_argument("--max-depth", type=int, default=8)
    args = ap.parse_args(argv)

    try:
        with open(args.policy, encoding="utf-8") as fh:
            policy = json.load(fh)
    except (OSError, ValueError) as exc:
        print(f"blast-radius: error: {exc}", file=sys.stderr)
        return 2
    report = compute_blast(args.principal, policy, max_depth=args.max_depth)

    if args.format == "json":
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    elif args.format == "dot":
        print(render_dot(report), end="")
    else:
        print(render_text(report))
    return 0


if __name__ == "__main__":
    sys.exit(main())
