from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class VulnerabilityFinding:
    cve: str
    package: str = ""
    installed_version: str = ""
    fixed_version: str = ""
    severity: str = ""
    cvss: float | None = None
    source: str = ""
    target: str = ""


@dataclass
class KevEntry:
    cve: str
    vendor_project: str = ""
    product: str = ""
    vulnerability_name: str = ""
    date_added: str = ""
    due_date: str = ""
    known_ransomware_campaign_use: str = ""


@dataclass
class EpssEntry:
    cve: str
    epss: float | None = None
    percentile: float | None = None


@dataclass
class RankedFinding:
    finding: VulnerabilityFinding
    score: float
    priority: str
    reasons: list[str] = field(default_factory=list)
    kev: KevEntry | None = None
    epss: EpssEntry | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "cve": self.finding.cve,
            "package": self.finding.package,
            "installed_version": self.finding.installed_version,
            "fixed_version": self.finding.fixed_version,
            "severity": self.finding.severity,
            "cvss": self.finding.cvss,
            "score": round(self.score, 2),
            "priority": self.priority,
            "reasons": self.reasons,
            "kev": self.kev is not None,
            "epss": self.epss.epss if self.epss else None,
            "epss_percentile": self.epss.percentile if self.epss else None,
            "source": self.finding.source,
            "target": self.finding.target,
        }
