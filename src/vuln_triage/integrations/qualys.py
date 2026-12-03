"""Qualys VMDR client: host detections + KnowledgeBase lookups (XML APIs)."""

from __future__ import annotations

import xml.etree.ElementTree as ET

import httpx

from ..models import Finding


class QualysClient:
    def __init__(self, http: httpx.Client):
        self.http = http

    def _get_xml(self, path: str, params: dict) -> ET.Element:
        r = self.http.get(path, params=params)
        r.raise_for_status()
        return ET.fromstring(r.content)

    def host_detections(self, ips: list[str] | None = None) -> list[dict]:
        params = {"action": "list"}
        if ips:
            params["ips"] = ",".join(ips)
        root = self._get_xml("/api/2.0/fo/asset/host/vm/detection/", params)
        hosts = []
        for h in root.iterfind("./RESPONSE/HOST_LIST/HOST"):
            dets = []
            for d in h.iterfind("./DETECTION_LIST/DETECTION"):
                dets.append({
                    "qid": int(d.findtext("QID")),
                    "type": d.findtext("TYPE", ""),
                    "severity": int(d.findtext("SEVERITY", "0")),
                    "status": d.findtext("STATUS", ""),
                    "results": d.findtext("RESULTS", ""),
                    "first_found": d.findtext("FIRST_FOUND_DATETIME"),
                })
            hosts.append({"ip": h.findtext("IP"), "dns": h.findtext("DNS"), "os": h.findtext("OS"), "detections": dets})
        return hosts

    def kb(self, qids: list[int]) -> dict[int, dict]:
        root = self._get_xml("/api/2.0/fo/knowledge_base/vuln/", {"action": "list", "ids": ",".join(map(str, qids))})
        out = {}
        for v in root.iterfind("./RESPONSE/VULN_LIST/VULN"):
            qid = int(v.findtext("QID"))
            out[qid] = {
                "title": v.findtext("TITLE", ""),
                "cves": [c.findtext("ID") for c in v.iterfind("./CVE_LIST/CVE")],
            }
        return out

    def findings(self) -> list[Finding]:
        """Active detections flattened to one Finding per (host, CVE)."""
        hosts = self.host_detections()
        qids = sorted({d["qid"] for h in hosts for d in h["detections"]})
        kb = self.kb(qids) if qids else {}
        out: list[Finding] = []
        for h in hosts:
            for d in h["detections"]:
                if d["status"] not in ("New", "Active", "Re-Opened"):
                    continue
                entry = kb.get(d["qid"], {"title": f"QID {d['qid']}", "cves": []})
                for cve in entry["cves"]:
                    out.append(Finding(
                        finding_id=f"{h['dns']}:{d['qid']}:{cve}",
                        host=h["dns"], ip=h["ip"], qid=d["qid"], qid_title=entry["title"], cve=cve,
                        detection_type=d["type"], scanner_severity=d["severity"],
                        scanner_results=d["results"], first_found=d["first_found"],
                    ))
        return out
