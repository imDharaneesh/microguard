"""Business-risk score from 0 to 100.

    risk = severity (CVSS-like, 0-10) x proof x exposure x data value x 10

proof:      confirmed by an exploit test = 1.0, unconfirmed = 0.3
exposure:   public app = 1.0, internal = 0.6 (from the repo profile)
data value: route touches a sensitive table = 1.0, otherwise 0.8

Library CVEs are not exploit-tested, so they use FIRST EPSS (exploit probability
in the next 30 days) and the CISA Known Exploited Vulnerabilities catalogue.
"""

from __future__ import annotations

import json
import time

import httpx

from ..config import get_settings
from ..models import SEVERITY, Finding, RepoProfile, Status

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def _cached_json(name: str, url: str, params: dict | None = None, max_age: int = 86400) -> dict | None:
    s = get_settings()
    path = s.data_dir / "cache" / name
    if path.exists() and time.time() - path.stat().st_mtime < max_age:
        return json.loads(path.read_text())
    if s.offline_feeds:
        return None
    try:
        r = httpx.get(url, params=params, timeout=15)
        r.raise_for_status()
        data = r.json()
        path.write_text(json.dumps(data))
        return data
    except (httpx.HTTPError, ValueError):
        return None


def kev_ids() -> set[str]:
    data = _cached_json("kev.json", KEV_URL)
    return {v["cveID"] for v in (data or {}).get("vulnerabilities", [])}


def epss(cves: list[str]) -> dict[str, float]:
    if not cves:
        return {}
    data = _cached_json("epss-" + "-".join(sorted(cves))[:120] + ".json", EPSS_URL, {"cve": ",".join(cves)})
    return {d["cve"]: float(d["epss"]) for d in (data or {}).get("data", [])}


def score(f: Finding, profile: RepoProfile, sql_text: str = "") -> int:
    if f.vuln_class == "dependency":
        cves = f.slots.get("cves", [])
        known = sorted(set(cves) & kev_ids())
        probs = epss(cves)
        p = max(probs.values(), default=None)
        if known:
            risk = 95
        elif p is not None:
            risk = round(40 + 55 * p)
        else:
            risk = 50
        f.risk_factors = {"epss": p, "kev": known, "feeds": "online" if p is not None or known else "unavailable"}
        f.risk = risk
        return risk
    sev = SEVERITY.get(f.vuln_class, ("", 5.0, ""))[1]
    proof = 1.0 if f.status in (Status.CONFIRMED, Status.FIXED, Status.VERIFIED) else 0.3
    exposure = 1.0 if profile.exposure == "public" else 0.6
    text = (sql_text or "").lower()
    data_value = 1.0 if (not profile.sensitive_tables or any(t in text for t in profile.sensitive_tables) or f.vuln_class == "secret") else 0.8
    f.risk = max(0, min(100, round(sev * proof * exposure * data_value * 10)))
    f.risk_factors = {"severity": sev, "proof": proof, "exposure": exposure, "data_value": data_value}
    return f.risk
