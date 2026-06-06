from __future__ import annotations

import json

from .models import RankedFinding


def render(ranked: list[RankedFinding], output_format: str) -> str:
    if output_format == "json":
        return render_json(ranked)
    if output_format == "markdown":
        return render_markdown(ranked)
    return render_table(ranked)


def render_json(ranked: list[RankedFinding]) -> str:
    return json.dumps([item.to_dict() for item in ranked], indent=2, sort_keys=True)


def render_markdown(ranked: list[RankedFinding]) -> str:
    lines = [
        "| Rank | Score | Priority | CVE | Package | Severity | CVSS | EPSS | KEV | Fix | Reasons |",
        "|---:|---:|---|---|---|---|---:|---:|---|---|---|",
    ]
    for index, item in enumerate(ranked, 1):
        f = item.finding
        epss = item.epss.epss if item.epss and item.epss.epss is not None else None
        lines.append(
            "| {rank} | {score:.1f} | {priority} | {cve} | {package} | {severity} | {cvss} | {epss} | {kev} | {fix} | {reasons} |".format(
                rank=index,
                score=item.score,
                priority=item.priority,
                cve=f.cve,
                package=escape_md(f.package or "-"),
                severity=f.severity.upper() or "-",
                cvss=format_float(f.cvss),
                epss=format_float(epss, precision=3),
                kev="yes" if item.kev else "no",
                fix=escape_md(f.fixed_version or "-"),
                reasons=escape_md("; ".join(item.reasons)),
            )
        )
    return "\n".join(lines)


def render_table(ranked: list[RankedFinding]) -> str:
    rows = []
    headers = ["#", "score", "priority", "cve", "package", "severity", "cvss", "epss", "kev", "fix"]
    for index, item in enumerate(ranked, 1):
        f = item.finding
        epss = item.epss.epss if item.epss and item.epss.epss is not None else None
        rows.append(
            [
                str(index),
                f"{item.score:.1f}",
                item.priority,
                f.cve,
                f.package or "-",
                f.severity.upper() or "-",
                format_float(f.cvss),
                format_float(epss, precision=3),
                "yes" if item.kev else "no",
                f.fixed_version or "-",
            ]
        )

    widths = [len(header) for header in headers]
    for row in rows:
        for index, cell in enumerate(row):
            widths[index] = max(widths[index], len(cell))

    lines = [format_row(headers, widths), format_row(["-" * width for width in widths], widths)]
    lines.extend(format_row(row, widths) for row in rows)
    return "\n".join(lines)


def format_row(row: list[str], widths: list[int]) -> str:
    return "  ".join(cell.ljust(widths[index]) for index, cell in enumerate(row))


def format_float(value: float | None, precision: int = 1) -> str:
    if value is None:
        return "-"
    return f"{value:.{precision}f}"


def escape_md(value: str) -> str:
    return value.replace("|", "\\|")
