from __future__ import annotations

import csv
import io
import json
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

from .models import EpssEntry, KevEntry


CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
FIRST_EPSS_URL = "https://api.first.org/data/v1/epss"


def load_kev(path: Path | None) -> dict[str, KevEntry]:
    if path is None:
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return parse_kev_json(data)


def parse_kev_json(data: Any) -> dict[str, KevEntry]:
    vulnerabilities = data.get("vulnerabilities", data if isinstance(data, list) else [])
    entries: dict[str, KevEntry] = {}
    for item in vulnerabilities:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cveID") or item.get("cve") or item.get("id") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        entries[cve] = KevEntry(
            cve=cve,
            vendor_project=str(item.get("vendorProject", "")),
            product=str(item.get("product", "")),
            vulnerability_name=str(item.get("vulnerabilityName", "")),
            date_added=str(item.get("dateAdded", "")),
            due_date=str(item.get("dueDate", "")),
            known_ransomware_campaign_use=str(item.get("knownRansomwareCampaignUse", "")),
        )
    return entries


def fetch_kev(timeout: int = 20) -> dict[str, KevEntry]:
    return parse_kev_json(fetch_json(CISA_KEV_URL, timeout=timeout))


def load_epss(path: Path | None) -> dict[str, EpssEntry]:
    if path is None:
        return {}
    text = path.read_text(encoding="utf-8")
    stripped = text.lstrip()
    if stripped.startswith("{") or stripped.startswith("["):
        return parse_epss_json(json.loads(text))
    return parse_epss_csv(text)


def parse_epss_json(data: Any) -> dict[str, EpssEntry]:
    rows = data.get("data", data if isinstance(data, list) else [])
    entries: dict[str, EpssEntry] = {}
    for item in rows:
        if not isinstance(item, dict):
            continue
        cve = str(item.get("cve") or item.get("CVE") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        entries[cve] = EpssEntry(
            cve=cve,
            epss=to_float(item.get("epss")),
            percentile=to_float(item.get("percentile")),
        )
    return entries


def parse_epss_csv(text: str) -> dict[str, EpssEntry]:
    entries: dict[str, EpssEntry] = {}
    reader = csv.DictReader(io.StringIO(text))
    for row in reader:
        cve = str(row.get("cve") or row.get("CVE") or "").upper()
        if not cve.startswith("CVE-"):
            continue
        entries[cve] = EpssEntry(
            cve=cve,
            epss=to_float(row.get("epss")),
            percentile=to_float(row.get("percentile")),
        )
    return entries


def fetch_epss(cves: list[str], timeout: int = 20) -> dict[str, EpssEntry]:
    entries: dict[str, EpssEntry] = {}
    unique = sorted(set(cves))
    for chunk in chunked(unique, 200):
        query = urllib.parse.urlencode({"cve": ",".join(chunk)})
        data = fetch_json(f"{FIRST_EPSS_URL}?{query}", timeout=timeout)
        entries.update(parse_epss_json(data))
    return entries


def fetch_json(url: str, timeout: int = 20) -> Any:
    request = urllib.request.Request(
        url,
        headers={
            "Accept": "application/json",
            "User-Agent": "patchrank/0.1 (+https://github.com/whatisproblem/patchrank)",
        },
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read().decode("utf-8"))


def chunked(items: list[str], size: int) -> list[list[str]]:
    return [items[index : index + size] for index in range(0, len(items), size)]


def to_float(value: object) -> float | None:
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None
