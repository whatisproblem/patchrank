from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .enrichment import fetch_epss, fetch_kev, load_epss, load_kev
from .output import render
from .parsers import parse_inputs
from .scoring import rank_findings


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="patchrank",
        description="Prioritize vulnerability patching with CVSS, EPSS, CISA KEV, and asset context.",
    )
    parser.add_argument("--version", action="version", version=f"patchrank {__version__}")

    subparsers = parser.add_subparsers(dest="command", required=True)
    rank = subparsers.add_parser("rank", help="Rank vulnerability findings")
    rank.add_argument("inputs", nargs="+", type=Path, help="Scanner report JSON or text file containing CVE IDs")
    rank.add_argument("--kev", type=Path, help="Local CISA KEV JSON file")
    rank.add_argument("--epss", type=Path, help="Local EPSS JSON or CSV file")
    rank.add_argument("--fetch-kev", action="store_true", help="Fetch the current public CISA KEV catalog")
    rank.add_argument("--fetch-epss", action="store_true", help="Fetch public FIRST EPSS scores for parsed CVEs")
    rank.add_argument("--internet-facing", action="store_true", help="Increase priority for internet-facing assets")
    rank.add_argument(
        "--asset-criticality",
        type=int,
        default=0,
        choices=range(0, 11),
        metavar="0-10",
        help="Business criticality boost from 0 to 10",
    )
    rank.add_argument("--format", choices=["table", "markdown", "json"], default="table", help="Output format")
    rank.add_argument("--limit", type=int, default=0, help="Limit number of displayed findings")
    rank.add_argument("--output", type=Path, help="Write report to a file instead of stdout")
    rank.set_defaults(func=run_rank)
    return parser


def run_rank(args: argparse.Namespace) -> int:
    try:
        findings = parse_inputs(args.inputs)
        if not findings:
            print("No CVE findings found in input.", file=sys.stderr)
            return 2

        kev = load_kev(args.kev)
        if args.fetch_kev:
            kev.update(fetch_kev())

        epss = load_epss(args.epss)
        if args.fetch_epss:
            epss.update(fetch_epss([finding.cve for finding in findings]))

        ranked = rank_findings(
            findings,
            kev=kev,
            epss=epss,
            asset_criticality=args.asset_criticality,
            internet_facing=args.internet_facing,
        )
        if args.limit:
            ranked = ranked[: args.limit]

        output = render(ranked, args.format)
        if args.output:
            args.output.write_text(output + "\n", encoding="utf-8")
        else:
            print(output)
        return 0
    except OSError as exc:
        print(f"patchrank: {exc}", file=sys.stderr)
        return 1
    except ValueError as exc:
        print(f"patchrank: {exc}", file=sys.stderr)
        return 1


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)
