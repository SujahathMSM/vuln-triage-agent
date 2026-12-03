"""NVD CVE API 2.0: description, CVSS and affected version ranges (CPE matches)."""

from __future__ import annotations

import time

import httpx

from ..models import CpeRange

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


class NvdClient:
    def __init__(self, api_key: str = "", http: httpx.Client | None = None):
        self.http = http or httpx.Client(timeout=30)
        self.api_key = api_key
        # NVD's public limits: 5 requests / 30 s without a key, 50 / 30 s with one.
        self.min_interval = 0.7 if api_key else 6.5
        self._last = 0.0

    def fetch(self, cve: str) -> dict:
        headers = {"apiKey": self.api_key} if self.api_key else {}
        for attempt in range(3):
            wait = self.min_interval - (time.monotonic() - self._last)
            if wait > 0:
                time.sleep(wait)
            self._last = time.monotonic()
            r = self.http.get(NVD_URL, params={"cveId": cve}, headers=headers)
            if r.status_code in (403, 429, 503):  # rate-limited or busy: back off
                time.sleep(self.min_interval * (attempt + 1))
                continue
            r.raise_for_status()
            return r.json()
        r.raise_for_status()
        raise RuntimeError(f"NVD did not answer for {cve}")


def trim(raw: dict) -> dict:
    """Keep only the fields we use (makes snapshot fixtures small)."""
    vulns = raw.get("vulnerabilities") or []
    if not vulns:
        return {"vulnerabilities": []}
    c = vulns[0]["cve"]
    metrics = {}
    for k in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if k in c.get("metrics", {}):
            metrics[k] = c["metrics"][k][:1]
            break
    return {"vulnerabilities": [{"cve": {
        "id": c["id"],
        "published": c.get("published"),
        "descriptions": [d for d in c.get("descriptions", []) if d.get("lang") == "en"],
        "metrics": metrics,
        "weaknesses": c.get("weaknesses", []),
        "configurations": c.get("configurations", []),
    }}]}


def parse(raw: dict) -> dict:
    """NVD JSON -> fields for CveIntel."""
    vulns = raw.get("vulnerabilities") or []
    if not vulns:
        return {}
    c = vulns[0]["cve"]
    desc = next((d["value"] for d in c.get("descriptions", []) if d.get("lang") == "en"), "")
    cvss, cvss_version = None, None
    for k, ver in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0")):
        m = c.get("metrics", {}).get(k)
        if m:
            # prefer NVD's own ("Primary") score when several are present
            primary = next((x for x in m if x.get("type") == "Primary"), m[0])
            cvss, cvss_version = float(primary["cvssData"]["baseScore"]), ver
            break
    cwes = sorted({d["value"] for w in c.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("value", "").startswith("CWE-")})
    affected: list[CpeRange] = []
    for conf in c.get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable"):
                    continue
                parts = cm["criteria"].split(":")
                if len(parts) < 7:
                    continue
                affected.append(CpeRange(
                    cpe_product=f"{parts[3]}:{parts[4]}",
                    version=parts[5].replace("\\", ""),
                    update=parts[6],
                    start_incl=cm.get("versionStartIncluding"),
                    start_excl=cm.get("versionStartExcluding"),
                    end_incl=cm.get("versionEndIncluding"),
                    end_excl=cm.get("versionEndExcluding"),
                ))
    return {
        "description": desc,
        "cvss": cvss,
        "cvss_version": cvss_version,
        "cwes": cwes,
        "published": c.get("published"),
        "affected": [a.model_dump() for a in affected],
    }
