"""ServiceNow-style CMDB client (Table API)."""

from __future__ import annotations

import httpx

from ..models import Asset, Software


def _criticality(value: str) -> int:
    # ServiceNow stores e.g. "1 - most critical"; default to 2 when missing/odd.
    try:
        return max(1, min(4, int(str(value).split("-")[0].strip())))
    except ValueError:
        return 2


class CmdbClient:
    def __init__(self, http: httpx.Client, page_size: int = 100):
        self.http = http
        self.page_size = page_size

    def _table(self, table: str, query: str | None = None) -> list[dict]:
        rows, offset = [], 0
        while True:
            params = {"sysparm_limit": self.page_size, "sysparm_offset": offset}
            if query:
                params["sysparm_query"] = query
            r = self.http.get(f"/api/now/table/{table}", params=params)
            r.raise_for_status()
            page = r.json()["result"]
            rows.extend(page)
            if len(page) < self.page_size:
                return rows
            offset += self.page_size

    def assets(self) -> dict[str, Asset]:
        """All servers with their installed software, keyed by hostname."""
        software: dict[str, list[Software]] = {}
        for s in self._table("cmdb_sam_sw_install"):
            software.setdefault(s["installed_on"], []).append(
                Software(name=s["display_name"], cpe_product=s["u_cpe_product"], version=s["version"])
            )
        out = {}
        for row in self._table("cmdb_ci_server"):
            out[row["name"]] = Asset(
                sys_id=row["sys_id"], name=row["name"], ip=row["ip_address"],
                environment=row.get("used_for", "Unknown"),
                criticality=_criticality(row.get("u_business_criticality", "")),
                internet_facing=str(row.get("u_internet_facing", "false")).lower() == "true",
                owner_group=row.get("support_group", "Unassigned"),
                software=software.get(row["sys_id"], []),
            )
        return out
