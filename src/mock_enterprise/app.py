"""Mock enterprise APIs: Qualys (XML), ServiceNow CMDB (JSON), Jira REST v2.

The shapes are modelled on the real APIs closely enough that swapping in a
real base URL and credentials is a config change, not a rewrite. Only the
endpoints and fields this project uses are implemented.

Run standalone:  mock-enterprise --port 8100
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import threading
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from importlib import resources
from pathlib import Path

from fastapi import Body, FastAPI, Header, HTTPException, Query, Request
from fastapi.responses import JSONResponse, Response


def _load(name: str) -> dict:
    return json.loads(resources.files("mock_enterprise").joinpath(f"data/{name}").read_text("utf-8"))


QUALYS = _load("qualys.json")
CMDB = _load("cmdb.json")

app = FastAPI(title="Mock Enterprise (Qualys / CMDB / Jira)")


# ---------------------------------------------------------------- auth
def _check_basic(authorization: str | None) -> None:
    user = os.environ.get("MOCK_USER", "demo")
    pw = os.environ.get("MOCK_PASS", "demo")
    expected = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    if not authorization or not secrets.compare_digest(authorization, expected):
        raise HTTPException(status_code=401, detail="Unauthorized")


# ---------------------------------------------------------------- Qualys
def _xml(root: ET.Element) -> Response:
    body = b'<?xml version="1.0" encoding="UTF-8" ?>\n' + ET.tostring(root, encoding="utf-8")
    return Response(content=body, media_type="text/xml")


@app.get("/api/2.0/fo/asset/host/vm/detection/")
def qualys_detections(
    action: str = Query(...),
    ips: str | None = Query(None),
    authorization: str | None = Header(None),
    x_requested_with: str | None = Header(None),
):
    _check_basic(authorization)
    if not x_requested_with:  # Qualys rejects API calls without this header
        raise HTTPException(status_code=400, detail="X-Requested-With header required")
    if action != "list":
        raise HTTPException(status_code=400, detail="unsupported action")
    wanted = set(ips.split(",")) if ips else None

    root = ET.Element("HOST_LIST_VM_DETECTION_OUTPUT")
    resp = ET.SubElement(root, "RESPONSE")
    ET.SubElement(resp, "DATETIME").text = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    host_list = ET.SubElement(resp, "HOST_LIST")
    for h in QUALYS["hosts"]:
        if wanted and h["ip"] not in wanted:
            continue
        he = ET.SubElement(host_list, "HOST")
        ET.SubElement(he, "ID").text = str(h["id"])
        ET.SubElement(he, "IP").text = h["ip"]
        ET.SubElement(he, "DNS").text = h["dns"]
        ET.SubElement(he, "OS").text = h["os"]
        dl = ET.SubElement(he, "DETECTION_LIST")
        sev = {k["qid"]: k["severity"] for k in QUALYS["knowledge_base"]}
        for d in h["detections"]:
            de = ET.SubElement(dl, "DETECTION")
            ET.SubElement(de, "QID").text = str(d["qid"])
            ET.SubElement(de, "TYPE").text = d["type"]
            ET.SubElement(de, "SEVERITY").text = str(sev[d["qid"]])
            ET.SubElement(de, "STATUS").text = d["status"]
            ET.SubElement(de, "RESULTS").text = d["results"]
            ET.SubElement(de, "FIRST_FOUND_DATETIME").text = d["first_found"]
    return _xml(root)


@app.get("/api/2.0/fo/knowledge_base/vuln/")
def qualys_kb(
    action: str = Query(...),
    ids: str = Query(...),
    authorization: str | None = Header(None),
    x_requested_with: str | None = Header(None),
):
    _check_basic(authorization)
    if not x_requested_with:
        raise HTTPException(status_code=400, detail="X-Requested-With header required")
    wanted = {int(i) for i in ids.split(",") if i.strip()}
    root = ET.Element("KNOWLEDGE_BASE_VULN_LIST_OUTPUT")
    resp = ET.SubElement(root, "RESPONSE")
    vl = ET.SubElement(resp, "VULN_LIST")
    for k in QUALYS["knowledge_base"]:
        if k["qid"] not in wanted:
            continue
        ve = ET.SubElement(vl, "VULN")
        ET.SubElement(ve, "QID").text = str(k["qid"])
        ET.SubElement(ve, "TITLE").text = k["title"]
        ET.SubElement(ve, "SEVERITY_LEVEL").text = str(k["severity"])
        cl = ET.SubElement(ve, "CVE_LIST")
        for c in k["cves"]:
            ce = ET.SubElement(cl, "CVE")
            ET.SubElement(ce, "ID").text = c
    return _xml(root)


# ---------------------------------------------------------------- ServiceNow CMDB
@app.get("/api/now/table/{table}")
def cmdb_table(
    table: str,
    sysparm_query: str | None = None,
    sysparm_limit: int = 100,
    sysparm_offset: int = 0,
    authorization: str | None = Header(None),
):
    _check_basic(authorization)
    if table == "cmdb_ci_server":
        rows = CMDB["servers"]
    elif table == "cmdb_sam_sw_install":
        rows = CMDB["software"]
    else:
        raise HTTPException(status_code=404, detail=f"table {table} not found")
    if sysparm_query:  # supports simple field=value[^field=value] queries
        for clause in sysparm_query.split("^"):
            field, _, value = clause.partition("=")
            rows = [r for r in rows if str(r.get(field)) == value]
    page = rows[sysparm_offset : sysparm_offset + sysparm_limit]
    return JSONResponse({"result": page}, headers={"X-Total-Count": str(len(rows))})


# ---------------------------------------------------------------- Jira REST v2
_jira_lock = threading.Lock()


def _jira_path() -> Path:
    return Path(os.environ.get("MOCK_JIRA_STORE", "data/mock_jira.json"))


def _jira_load() -> dict:
    p = _jira_path()
    if p.exists():
        return json.loads(p.read_text("utf-8"))
    return {"next": 1, "issues": {}}


def _jira_save(db: dict) -> None:
    p = _jira_path()
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(db, indent=2), "utf-8")


@app.post("/rest/api/2/issue", status_code=201)
def jira_create(request: Request, payload: dict = Body(...), authorization: str | None = Header(None)):
    _check_basic(authorization)
    fields = payload.get("fields") or {}
    for required in ("project", "summary", "issuetype"):
        if required not in fields:
            raise HTTPException(status_code=400, detail={"errors": {required: "required"}})
    with _jira_lock:
        db = _jira_load()
        n = db["next"]
        db["next"] = n + 1
        key = f"{fields['project']['key']}-{n}"
        now = datetime.now(timezone.utc).isoformat()
        db["issues"][key] = {
            "id": str(10000 + n),
            "key": key,
            "fields": {**fields, "status": {"name": "To Do", "statusCategory": {"key": "new"}},
                       "created": now, "comment": {"comments": []}},
        }
        _jira_save(db)
    base = str(request.base_url).rstrip("/")
    return {"id": str(10000 + n), "key": key, "self": f"{base}/rest/api/2/issue/{10000 + n}"}


@app.get("/rest/api/2/issue/{key}")
def jira_get(key: str, authorization: str | None = Header(None)):
    _check_basic(authorization)
    issue = _jira_load()["issues"].get(key)
    if not issue:
        raise HTTPException(status_code=404, detail="Issue does not exist")
    return issue


@app.post("/rest/api/2/issue/{key}/comment", status_code=201)
def jira_comment(key: str, payload: dict = Body(...), authorization: str | None = Header(None)):
    _check_basic(authorization)
    with _jira_lock:
        db = _jira_load()
        issue = db["issues"].get(key)
        if not issue:
            raise HTTPException(status_code=404, detail="Issue does not exist")
        c = {"id": str(len(issue["fields"]["comment"]["comments"]) + 1), "body": payload.get("body", ""),
             "created": datetime.now(timezone.utc).isoformat()}
        issue["fields"]["comment"]["comments"].append(c)
        _jira_save(db)
    return c


@app.get("/rest/api/2/search")
def jira_search_removed():
    # Jira Cloud removed this endpoint; mirror that so the client can't regress to it.
    return JSONResponse(status_code=410, content={"errorMessages": [
        "The requested API has been removed. Please migrate to the /rest/api/3/search/jql API."]})


@app.get("/rest/api/2/search/jql")
def jira_search(jql: str = "", maxResults: int = 50, fields: str = "", authorization: str | None = Header(None)):
    """Supports only: labels = "x" [AND labels = "y" ...] [AND statusCategory != Done]."""
    _check_basic(authorization)
    import re

    labels = re.findall(r'labels\s*=\s*"([^"]+)"', jql)
    open_only = "statusCategory != Done" in jql
    hits = []
    for issue in _jira_load()["issues"].values():
        f = issue["fields"]
        if not all(lbl in f.get("labels", []) for lbl in labels):
            continue
        if open_only and f["status"]["statusCategory"]["key"] == "done":
            continue
        hits.append(issue)
    return {"issues": hits[:maxResults], "isLast": len(hits) <= maxResults}


def main() -> None:
    import argparse

    import uvicorn

    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8100)
    a = ap.parse_args()
    uvicorn.run(app, host=a.host, port=a.port)


if __name__ == "__main__":
    main()
