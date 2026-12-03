"""FIRST EPSS scores and the CISA Known Exploited Vulnerabilities catalog."""

from __future__ import annotations

import httpx

EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


def fetch_epss(cves: list[str], http: httpx.Client) -> dict:
    """Raw EPSS API response for up to ~100 CVEs per call."""
    data: list[dict] = []
    meta: dict = {}
    for i in range(0, len(cves), 100):
        r = http.get(EPSS_URL, params={"cve": ",".join(cves[i:i + 100])})
        r.raise_for_status()
        body = r.json()
        data.extend(body.get("data", []))
        meta = {k: v for k, v in body.items() if k != "data"}
    return {**meta, "data": data}


def parse_epss(raw: dict) -> dict[str, dict]:
    return {
        row["cve"]: {"epss": float(row["epss"]), "epss_percentile": float(row["percentile"]), "epss_date": row.get("date")}
        for row in raw.get("data", [])
    }


def fetch_kev(http: httpx.Client) -> dict:
    r = http.get(KEV_URL)
    r.raise_for_status()
    return r.json()


def parse_kev(raw: dict) -> dict[str, dict]:
    out = {}
    for v in raw.get("vulnerabilities", []):
        out[v["cveID"]] = {
            "kev": True,
            "kev_date_added": v.get("dateAdded"),
            "kev_ransomware": v.get("knownRansomwareCampaignUse", "").lower() == "known",
            "kev_required_action": v.get("requiredAction"),
        }
    return out
