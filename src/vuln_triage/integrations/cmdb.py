"""ServiceNow-style CMDB client (Table API)."""

from __future__ import annotations

import httpx

from ..models import Asset, Software


def _v(row: dict, field: str, default: str = "", display: bool = True) -> str:
    """Field value from the mock (plain string) or ServiceNow with sysparm_display_value=all
    ({"value": ..., "display_value": ...}). IDs use the raw value, labels the display value."""
    x = row.get(field, default)
    if isinstance(x, dict):
        x = x.get("display_value" if display else "value") or x.get("value") or default
    return str(x) if x is not None else default


def _criticality(value: str) -> int:
    # ServiceNow stores e.g. "1 - most critical"; default to 2 when missing/odd.
    try:
        return max(1, min(4, int(str(value).split("-")[0].strip())))
    except ValueError:
        return 2


class MissingTable(Exception):
    """The instance doesn't have this table (e.g. a plugin isn't installed)."""


class CmdbClient:
    def __init__(self, http: httpx.Client, page_size: int = 100):
        self.http = http
        self.page_size = page_size
        self.software_model: str | None = None  # set by assets(); reported by the live check

    def _table(self, table: str, query: str | None = None, fields: str | None = None) -> list[dict]:
        rows, offset = [], 0
        while True:
            params = {"sysparm_limit": self.page_size, "sysparm_offset": offset,
                      "sysparm_display_value": "all", "sysparm_exclude_reference_link": "true"}
            if query:
                params["sysparm_query"] = query
            if fields:
                params["sysparm_fields"] = fields
            r = self.http.get(f"/api/now/table/{table}", params=params)
            if r.status_code in (400, 404) and offset == 0 and "table" in r.text.lower():
                raise MissingTable(table)
            r.raise_for_status()
            page = r.json()["result"]
            rows.extend(page)
            if len(page) < self.page_size:
                return rows
            offset += self.page_size

    def _software(self) -> dict[str, list[Software]]:
        """Installed software per server sys_id.

        Two ServiceNow data models are supported:
          * cmdb_sam_sw_install: Software Asset Management plugin (one row per install)
          * cmdb_software_instance -> cmdb_ci_spkg: base CMDB, available on every instance
            (a software package record linked to a server), read with dot-walked fields
        """
        out: dict[str, list[Software]] = {}
        try:
            rows = self._table("cmdb_sam_sw_install")
            self.software_model = "cmdb_sam_sw_install"
            for s in rows:
                cpe = _v(s, "u_cpe_product")
                if cpe:  # can't match against NVD without a product mapping
                    out.setdefault(_v(s, "installed_on", display=False), []).append(
                        Software(name=_v(s, "display_name"), cpe_product=cpe, version=_v(s, "version")))
            return out
        except MissingTable:
            pass
        self.software_model = "cmdb_software_instance"
        rows = self._table("cmdb_software_instance",
                           fields="installed_on,software.name,software.version,software.u_cpe_product")
        for s in rows:
            cpe = _v(s, "software.u_cpe_product")
            if cpe:
                out.setdefault(_v(s, "installed_on", display=False), []).append(
                    Software(name=_v(s, "software.name"), cpe_product=cpe, version=_v(s, "software.version")))
        return out

    def assets(self) -> dict[str, Asset]:
        """All servers with their installed software, keyed by hostname."""
        software = self._software()
        out = {}
        for row in self._table("cmdb_ci_server"):
            sys_id = _v(row, "sys_id", display=False)
            name = _v(row, "name")
            out[name] = Asset(
                sys_id=sys_id, name=name, ip=_v(row, "ip_address"),
                environment=_v(row, "used_for", "Unknown") or "Unknown",
                criticality=_criticality(_v(row, "u_business_criticality")),
                # standard ServiceNow field (inherited from cmdb_ci_hardware)
                internet_facing=_v(row, "internet_facing", "false", display=False).lower() == "true",
                owner_group=_v(row, "support_group", "Unassigned") or "Unassigned",
                produces_artifacts=_v(row, "u_produces_artifacts", "false", display=False).lower() == "true",
                software=software.get(sys_id, []),
            )
        return out
