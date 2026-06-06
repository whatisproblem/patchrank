from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import VulnerabilityFinding


CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE)


def parse_inputs(paths: list[Path]) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    for path in paths:
        findings.extend(parse_input(path))
    return deduplicate_findings(findings)


def parse_input(path: Path) -> list[VulnerabilityFinding]:
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            return parse_plain_text(text, str(path))
        return parse_json(data, str(path))
    return parse_plain_text(text, str(path))


def parse_json(data: Any, source: str) -> list[VulnerabilityFinding]:
    if isinstance(data, dict) and isinstance(data.get("Results"), list):
        return parse_trivy(data, source)
    if isinstance(data, dict) and isinstance(data.get("matches"), list):
        return parse_grype(data, source)
    if isinstance(data, dict) and isinstance(data.get("vulnerabilities"), list):
        return parse_generic(data["vulnerabilities"], source)
    if isinstance(data, list):
        return parse_generic(data, source)
    return []


def parse_trivy(data: dict[str, Any], source: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    for result in data.get("Results", []):
        target = str(result.get("Target", ""))
        for item in result.get("Vulnerabilities", []) or []:
            cve = normalize_cve(item.get("VulnerabilityID", ""))
            if not cve:
                continue
            findings.append(
                VulnerabilityFinding(
                    cve=cve,
                    package=str(item.get("PkgName", "")),
                    installed_version=str(item.get("InstalledVersion", "")),
                    fixed_version=first_fixed_version(item.get("FixedVersion", "")),
                    severity=str(item.get("Severity", "")),
                    cvss=extract_cvss(item),
                    source=source,
                    target=target,
                )
            )
    return findings


def parse_grype(data: dict[str, Any], source: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    target = ""
    descriptor = data.get("descriptor")
    if isinstance(descriptor, dict):
        target = str(descriptor.get("name", ""))

    for match in data.get("matches", []):
        vulnerability = match.get("vulnerability", {}) or {}
        artifact = match.get("artifact", {}) or {}
        cve = normalize_cve(vulnerability.get("id", ""))
        if not cve:
            continue
        findings.append(
            VulnerabilityFinding(
                cve=cve,
                package=str(artifact.get("name", "")),
                installed_version=str(artifact.get("version", "")),
                fixed_version=first_fixed_version((vulnerability.get("fix") or {}).get("versions", "")),
                severity=str(vulnerability.get("severity", "")),
                cvss=extract_cvss(vulnerability),
                source=source,
                target=target,
            )
        )
    return findings


def parse_generic(items: list[Any], source: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    for item in items:
        if isinstance(item, str):
            cve = normalize_cve(item)
            if cve:
                findings.append(VulnerabilityFinding(cve=cve, source=source))
            continue
        if not isinstance(item, dict):
            continue
        cve = normalize_cve(
            item.get("cve")
            or item.get("id")
            or item.get("vulnerability_id")
            or item.get("vulnerabilityID")
            or item.get("VulnerabilityID")
            or ""
        )
        if not cve:
            continue
        findings.append(
            VulnerabilityFinding(
                cve=cve,
                package=str(item.get("package") or item.get("pkgName") or item.get("PkgName") or ""),
                installed_version=str(item.get("installed_version") or item.get("InstalledVersion") or ""),
                fixed_version=first_fixed_version(item.get("fixed_version") or item.get("FixedVersion") or ""),
                severity=str(item.get("severity") or item.get("Severity") or ""),
                cvss=to_float(item.get("cvss") or item.get("CVSS")),
                source=source,
                target=str(item.get("target") or item.get("Target") or ""),
            )
        )
    return findings


def parse_plain_text(text: str, source: str) -> list[VulnerabilityFinding]:
    findings: list[VulnerabilityFinding] = []
    for line in text.splitlines():
        match = CVE_RE.search(line)
        if not match:
            continue
        findings.append(VulnerabilityFinding(cve=normalize_cve(match.group(0)), source=source))
    return findings


def deduplicate_findings(findings: list[VulnerabilityFinding]) -> list[VulnerabilityFinding]:
    merged: dict[tuple[str, str, str], VulnerabilityFinding] = {}
    for finding in findings:
        key = (finding.cve, finding.package, finding.target)
        current = merged.get(key)
        if current is None:
            merged[key] = finding
            continue
        current.cvss = max_optional(current.cvss, finding.cvss)
        current.severity = stronger_severity(current.severity, finding.severity)
        current.fixed_version = current.fixed_version or finding.fixed_version
        current.installed_version = current.installed_version or finding.installed_version
        current.source = merge_source(current.source, finding.source)
    return list(merged.values())


def normalize_cve(value: object) -> str:
    match = CVE_RE.search(str(value))
    return match.group(0).upper() if match else ""


def first_fixed_version(value: object) -> str:
    if isinstance(value, list):
        return ", ".join(str(item) for item in value if item)
    return str(value or "")


def extract_cvss(item: dict[str, Any]) -> float | None:
    direct = to_float(item.get("CVSS") or item.get("cvss"))
    if direct is not None:
        return direct

    cvss = item.get("CVSS")
    if isinstance(cvss, dict):
        scores: list[float] = []
        for vendor_data in cvss.values():
            if isinstance(vendor_data, dict):
                score = to_float(vendor_data.get("V3Score") or vendor_data.get("V2Score") or vendor_data.get("Score"))
                if score is not None:
                    scores.append(score)
        if scores:
            return max(scores)

    cvss_list = item.get("cvss")
    if isinstance(cvss_list, list):
        scores = []
        for entry in cvss_list:
            if not isinstance(entry, dict):
                continue
            metrics = entry.get("metrics", {})
            if isinstance(metrics, dict):
                score = to_float(metrics.get("baseScore"))
                if score is not None:
                    scores.append(score)
        if scores:
            return max(scores)
    return None


def to_float(value: object) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def max_optional(a: float | None, b: float | None) -> float | None:
    if a is None:
        return b
    if b is None:
        return a
    return max(a, b)


SEVERITY_ORDER = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "UNKNOWN": 0,
    "": 0,
}


def stronger_severity(a: str, b: str) -> str:
    return a if SEVERITY_ORDER.get(a.upper(), 0) >= SEVERITY_ORDER.get(b.upper(), 0) else b


def merge_source(a: str, b: str) -> str:
    if not a:
        return b
    if not b or b in a.split(","):
        return a
    return f"{a},{b}"
