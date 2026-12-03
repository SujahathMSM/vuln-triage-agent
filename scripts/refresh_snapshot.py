"""Rebuild fixtures/ from the live NVD, EPSS and KEV APIs.

The snapshot lets the demo and tests run offline. Run this when you change
the mock scan data or want fresher numbers:

    python scripts/refresh_snapshot.py
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vuln_triage.sources import nvd  # noqa: E402
from vuln_triage.sources.epss_kev import fetch_epss, fetch_kev  # noqa: E402


def main() -> None:
    scan = json.loads((ROOT / "src/mock_enterprise/data/qualys.json").read_text("utf-8"))
    cves = sorted({c for k in scan["knowledge_base"] for c in k["cves"]})
    fx = ROOT / "fixtures"
    (fx / "nvd").mkdir(parents=True, exist_ok=True)
    http = httpx.Client(timeout=60, follow_redirects=True)

    client = nvd.NvdClient(os.environ.get("NVD_API_KEY", ""), http)
    for cve in cves:
        print("NVD", cve)
        (fx / "nvd" / f"{cve}.json").write_text(json.dumps(nvd.trim(client.fetch(cve)), indent=1), "utf-8")

    print("EPSS")
    (fx / "epss.json").write_text(json.dumps(fetch_epss(cves, http), indent=1), "utf-8")

    print("KEV")
    kev = fetch_kev(http)
    subset = [v for v in kev["vulnerabilities"] if v["cveID"] in set(cves)]
    (fx / "kev.json").write_text(json.dumps({
        "title": kev.get("title"),
        "catalogVersion": kev.get("catalogVersion"),
        "dateReleased": kev.get("dateReleased"),
        "note": "Subset of the CISA KEV catalog. covered_cves were checked against the full catalog at snapshot time.",
        "covered_cves": cves,
        "vulnerabilities": subset,
    }, indent=1), "utf-8")
    print(f"done: {len(cves)} CVEs, {len(subset)} in KEV")


if __name__ == "__main__":
    main()
