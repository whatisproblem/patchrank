from __future__ import annotations

from .models import EpssEntry, KevEntry, RankedFinding, VulnerabilityFinding


SEVERITY_POINTS = {
    "CRITICAL": 18,
    "HIGH": 13,
    "MEDIUM": 8,
    "LOW": 3,
    "UNKNOWN": 1,
    "": 0,
}


def rank_findings(
    findings: list[VulnerabilityFinding],
    kev: dict[str, KevEntry] | None = None,
    epss: dict[str, EpssEntry] | None = None,
    asset_criticality: int = 0,
    internet_facing: bool = False,
) -> list[RankedFinding]:
    kev = kev or {}
    epss = epss or {}
    ranked = [
        score_finding(
            finding=finding,
            kev_entry=kev.get(finding.cve),
            epss_entry=epss.get(finding.cve),
            asset_criticality=asset_criticality,
            internet_facing=internet_facing,
        )
        for finding in findings
    ]
    return sorted(ranked, key=lambda item: (-item.score, item.finding.cve, item.finding.package))


def score_finding(
    finding: VulnerabilityFinding,
    kev_entry: KevEntry | None = None,
    epss_entry: EpssEntry | None = None,
    asset_criticality: int = 0,
    internet_facing: bool = False,
) -> RankedFinding:
    reasons: list[str] = []
    score = 0.0

    if kev_entry is not None:
        score += 60
        reasons.append("known exploited in CISA KEV")
        if kev_entry.known_ransomware_campaign_use.lower() == "known":
            score += 5
            reasons.append("known ransomware campaign use")

    if epss_entry and epss_entry.epss is not None:
        points = clamp(epss_entry.epss, 0.0, 1.0) * 30
        score += points
        reasons.append(f"EPSS {epss_entry.epss:.3f}")

    if finding.cvss is not None:
        points = clamp(finding.cvss, 0.0, 10.0) * 2
        score += points
        reasons.append(f"CVSS {finding.cvss:.1f}")
    else:
        severity_points = SEVERITY_POINTS.get(finding.severity.upper(), 0)
        if severity_points:
            score += severity_points
            reasons.append(f"{finding.severity.upper()} severity")

    if finding.fixed_version:
        score += 5
        reasons.append("fix available")

    if internet_facing:
        score += 10
        reasons.append("internet-facing asset")

    if asset_criticality:
        criticality = int(clamp(asset_criticality, 0, 10))
        score += criticality
        reasons.append(f"asset criticality {criticality}/10")

    score = min(score, 100.0)
    return RankedFinding(
        finding=finding,
        score=score,
        priority=priority_for_score(score),
        reasons=reasons or ["no enrichment signals"],
        kev=kev_entry,
        epss=epss_entry,
    )


def priority_for_score(score: float) -> str:
    if score >= 80:
        return "patch-now"
    if score >= 60:
        return "urgent"
    if score >= 40:
        return "soon"
    return "monitor"


def clamp(value: float | int, minimum: float | int, maximum: float | int) -> float:
    return float(max(minimum, min(maximum, value)))
