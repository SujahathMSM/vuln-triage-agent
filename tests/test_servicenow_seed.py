"""seed_servicenow.py + CmdbClient against a fake ServiceNow Table API.

The fake behaves like a developer instance without the SAM plugin: cmdb_sam_sw_install
doesn't exist ("Invalid table"), software lives in cmdb_ci_spkg + cmdb_software_instance,
and reads use sysparm_display_value=all with dot-walked fields.
"""

import importlib.util
import json
import uuid
from pathlib import Path

import httpx

from vuln_triage.integrations.cmdb import CmdbClient

ROOT = Path(__file__).resolve().parents[1]


def load_seed():
    spec = importlib.util.spec_from_file_location("seed_servicenow", ROOT / "scripts" / "seed_servicenow.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeServiceNow:
    def __init__(self, tables, columns):
        self.db = {t: [] for t in tables}
        self.columns = columns  # {(table, column)}

    def _match(self, row, query):
        for clause in filter(None, (query or "").split("^")):
            field, _, value = clause.partition("=")
            if str(row.get(field, "")) != value:
                return False
        return True

    def _render(self, table, row, fields, display_all):
        names = fields.split(",") if fields else list(row)
        out = {}
        for f in names:
            if "." in f:  # dot-walk through a reference
                ref, _, sub = f.partition(".")
                target = next((r for t in self.db.values() for r in t if r["sys_id"] == row.get(ref)), {})
                v = target.get(sub, "")
            else:
                v = row.get(f, "")
            out[f] = {"value": v, "display_value": v} if display_all else v
        return out

    def __call__(self, request: httpx.Request) -> httpx.Response:
        parts = request.url.path.split("/")  # /api/now/table/<t>[/<sys_id>]
        table, sid = parts[4], (parts[5] if len(parts) > 5 else None)
        p = request.url.params
        if table == "sys_db_object":
            name = p.get("sysparm_query", "").partition("=")[2]
            return httpx.Response(200, json={"result": [{"sys_id": name}] if name in self.db else []})
        if table == "sys_dictionary":
            q = dict(c.split("=") for c in p.get("sysparm_query", "").split("^"))
            hit = (q["name"], q["element"]) in self.columns
            return httpx.Response(200, json={"result": [{"sys_id": "x"}] if hit else []})
        if table not in self.db:
            return httpx.Response(400, json={"error": {"message": f"Invalid table {table}"}})
        rows = self.db[table]
        if request.method == "GET":
            hits = [r for r in rows if self._match(r, p.get("sysparm_query"))]
            off, lim = int(p.get("sysparm_offset", 0)), int(p.get("sysparm_limit", 100))
            all_ = p.get("sysparm_display_value") == "all"
            return httpx.Response(200, json={"result": [self._render(table, r, p.get("sysparm_fields"), all_)
                                                        for r in hits[off:off + lim]]})
        if request.method == "POST":
            row = {**json.loads(request.content), "sys_id": uuid.uuid4().hex}
            rows.append(row)
            return httpx.Response(201, json={"result": row})
        row = next(r for r in rows if r["sys_id"] == sid)
        if request.method == "PATCH":
            row.update(json.loads(request.content))
            return httpx.Response(200, json={"result": row})
        rows.remove(row)  # DELETE
        return httpx.Response(204)


def _client(fake):
    return httpx.Client(base_url="https://dev1.service-now.com", transport=httpx.MockTransport(fake))


BASE_TABLES = ["cmdb_ci_server", "sys_user_group", "cmdb_ci_spkg", "cmdb_software_instance"]
BASE_COLUMNS = {("cmdb_ci_server", "u_business_criticality"), ("cmdb_ci_server", "u_produces_artifacts"),
                ("cmdb_ci_spkg", "u_cpe_product")}


def test_seed_then_read_on_instance_without_sam_plugin():
    seed = load_seed()
    fake = FakeServiceNow(BASE_TABLES, BASE_COLUMNS)
    c = _client(fake)
    model, sw_table = seed.software_model(c)
    assert (model, sw_table) == ("base", "cmdb_ci_spkg")
    assert seed.check_fields(c, sw_table)
    seed.seed(c, model)
    seed.seed(c, model)  # re-running must not duplicate anything
    assert len(fake.db["cmdb_ci_server"]) == 13 and len(fake.db["cmdb_software_instance"]) == 17

    client = CmdbClient(_client(fake), page_size=5)
    assets = client.assets()
    assert client.software_model == "cmdb_software_instance"
    pay = assets["srv-pay-web-01"]
    assert pay.criticality == 1 and pay.internet_facing and pay.owner_group
    assert {(s.cpe_product, s.version) for s in pay.software} == {
        ("apache:http_server", "2.4.49"), ("openssl:openssl", "1.1.1k"), ("openbsd:openssh", "8.9p1")}
    assert assets["srv-build-01"].produces_artifacts and not assets["srv-pay-web-01"].produces_artifacts

    seed.delete(c, model)
    assert not fake.db["cmdb_ci_server"] and not fake.db["cmdb_software_instance"] and not fake.db["cmdb_ci_spkg"]


def test_missing_column_is_reported():
    seed = load_seed()
    c = _client(FakeServiceNow(BASE_TABLES, BASE_COLUMNS - {("cmdb_ci_spkg", "u_cpe_product")}))
    assert not seed.check_fields(c, "cmdb_ci_spkg")
