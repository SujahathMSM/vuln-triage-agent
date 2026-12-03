"""Load the demo assets into a real ServiceNow instance (e.g. a free developer instance).

Creates the 13 servers and their installed software from src/mock_enterprise/data/cmdb.json,
so the scanner hostnames in the Qualys data match real CMDB records. Safe to re-run: existing
records are updated, not duplicated. Everything it creates is tagged so --delete can remove it.

    python scripts/seed_servicenow.py            # check custom fields, then create/update
    python scripts/seed_servicenow.py --delete   # remove everything this script created

Uses CMDB_URL / CMDB_USER / CMDB_PASS from .env (an admin account on a dev instance).
Works with the SAM plugin table (cmdb_sam_sw_install) or, without it, the base CMDB
(cmdb_ci_spkg + cmdb_software_instance).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from vuln_triage.config import get_settings  # noqa: E402

TAG = "vuln-triage-demo"  # stored in correlation_id on every record we create
SERVER_COLUMNS = ["u_business_criticality", "u_produces_artifacts"]  # internet_facing is built in


def client() -> httpx.Client:
    s = get_settings()
    if "127.0.0.1" in s.cmdb_url or "localhost" in s.cmdb_url:
        sys.exit("CMDB_URL points at localhost. Set it to your instance, e.g. https://devXXXXX.service-now.com")
    return httpx.Client(base_url=s.cmdb_url.rstrip("/"), auth=(s.cmdb_user, s.cmdb_pass), timeout=60,
                        headers={"Accept": "application/json", "Content-Type": "application/json"})


def get(c: httpx.Client, table: str, query: str, fields: str = "sys_id") -> list[dict]:
    r = c.get(f"/api/now/table/{table}", params={"sysparm_query": query, "sysparm_fields": fields,
                                                  "sysparm_limit": 100})
    if r.status_code == 401:
        sys.exit("401 from ServiceNow: check CMDB_USER / CMDB_PASS (and that the instance is awake).")
    r.raise_for_status()
    return r.json()["result"]


def table_exists(c: httpx.Client, table: str) -> bool:
    return bool(get(c, "sys_db_object", f"name={table}"))


def software_model(c: httpx.Client) -> tuple[str, str]:
    """(model, table that needs u_cpe_product). Prefer the SAM plugin table if installed,
    otherwise the base CMDB: cmdb_ci_spkg (package) + cmdb_software_instance (link to server)."""
    if table_exists(c, "cmdb_sam_sw_install"):
        return "sam", "cmdb_sam_sw_install"
    if table_exists(c, "cmdb_software_instance") and table_exists(c, "cmdb_ci_spkg"):
        return "base", "cmdb_ci_spkg"
    sys.exit("Neither cmdb_sam_sw_install nor cmdb_software_instance/cmdb_ci_spkg exists on this instance.")


def check_fields(c: httpx.Client, sw_table: str) -> bool:
    ok = True
    for table, col in [("cmdb_ci_server", x) for x in SERVER_COLUMNS] + [(sw_table, "u_cpe_product")]:
        if not get(c, "sys_dictionary", f"name={table}^element={col}"):
            print(f"  missing column {table}.{col}")
            ok = False
    return ok


def upsert(c: httpx.Client, table: str, query: str, body: dict) -> tuple[str, str]:
    existing = get(c, table, query)
    if existing:
        sid = existing[0]["sys_id"]
        c.patch(f"/api/now/table/{table}/{sid}", json=body).raise_for_status()
        return sid, "updated"
    r = c.post(f"/api/now/table/{table}", json=body)
    r.raise_for_status()
    return r.json()["result"]["sys_id"], "created"


def seed(c: httpx.Client, model: str) -> None:
    data = json.loads((ROOT / "src/mock_enterprise/data/cmdb.json").read_text("utf-8"))
    groups: dict[str, str] = {}
    for name in sorted({s["support_group"] for s in data["servers"]}):
        groups[name], _ = upsert(c, "sys_user_group", f"name={name}", {"name": name})

    mock_to_real: dict[str, str] = {}
    for s in data["servers"]:
        body = {
            "name": s["name"], "ip_address": s["ip_address"], "used_for": s["used_for"],
            "u_business_criticality": s["u_business_criticality"],
            "internet_facing": s["internet_facing"],
            "u_produces_artifacts": s.get("u_produces_artifacts", "false"),
            "support_group": groups[s["support_group"]], "correlation_id": TAG,
        }
        mock_to_real[s["sys_id"]], action = upsert(c, "cmdb_ci_server", f"name={s['name']}", body)
        print(f"  server   {s['name']:18} {action}")

    for sw in data["software"]:
        host = mock_to_real[sw["installed_on"]]
        if model == "sam":
            body = {"display_name": sw["display_name"], "version": sw["version"], "installed_on": host,
                    "u_cpe_product": sw["u_cpe_product"]}
            _, action = upsert(c, "cmdb_sam_sw_install",
                               f"installed_on={host}^display_name={sw['display_name']}", body)
        else:  # base CMDB: one package record per name+version, linked to the server
            pkg, _ = upsert(c, "cmdb_ci_spkg", f"name={sw['display_name']}^version={sw['version']}",
                            {"name": sw["display_name"], "version": sw["version"],
                             "u_cpe_product": sw["u_cpe_product"], "correlation_id": TAG})
            _, action = upsert(c, "cmdb_software_instance", f"installed_on={host}^software={pkg}",
                               {"installed_on": host, "software": pkg, "name": sw["display_name"]})
        print(f"  software {sw['display_name']:20} {sw['version']:11} {action}")

    # read back one record: catches custom columns that silently didn't save
    row = get(c, "cmdb_ci_server", "name=srv-build-01", "name,u_produces_artifacts,internet_facing")[0]
    print(f"\nRead back srv-build-01: {row}")
    if str(row.get("u_produces_artifacts")).lower() != "true":
        sys.exit("u_produces_artifacts did not save as true: check the column type is True/False.")
    if str(row.get("internet_facing")).lower() != "false":
        sys.exit("internet_facing did not save as false for srv-build-01.")


def delete(c: httpx.Client, model: str) -> None:
    link_table = "cmdb_sam_sw_install" if model == "sam" else "cmdb_software_instance"
    for s in get(c, "cmdb_ci_server", f"correlation_id={TAG}", "sys_id,name"):
        for sw in get(c, link_table, f"installed_on={s['sys_id']}"):
            c.delete(f"/api/now/table/{link_table}/{sw['sys_id']}").raise_for_status()
        c.delete(f"/api/now/table/cmdb_ci_server/{s['sys_id']}").raise_for_status()
        print(f"  deleted {s['name']}")
    if model == "base":
        for p in get(c, "cmdb_ci_spkg", f"correlation_id={TAG}", "sys_id,name"):
            c.delete(f"/api/now/table/cmdb_ci_spkg/{p['sys_id']}").raise_for_status()
            print(f"  deleted package {p['name']}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--delete", action="store_true", help="remove records created by this script")
    a = ap.parse_args()
    c = client()
    model, sw_table = software_model(c)
    print(f"Software model: {'SAM plugin (cmdb_sam_sw_install)' if model == 'sam' else 'base CMDB (cmdb_ci_spkg + cmdb_software_instance)'}")
    if a.delete:
        delete(c, model)
        return
    print("Checking custom columns...")
    if not check_fields(c, sw_table):
        sys.exit("Add the missing columns (README: 'Running against real Jira and ServiceNow'), then re-run.")
    print("Seeding...")
    seed(c, model)
    print("\nDone. 13 servers and 17 software installs are in your CMDB (srv-legacy-01 is left out on purpose).")


if __name__ == "__main__":
    main()
