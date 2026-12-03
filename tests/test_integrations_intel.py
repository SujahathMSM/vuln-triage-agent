import httpx
import respx

from vuln_triage.integrations import make_client
from vuln_triage.integrations.cmdb import CmdbClient
from vuln_triage.integrations.qualys import QualysClient
from vuln_triage.sources.epss_kev import EPSS_URL, KEV_URL
from vuln_triage.sources.intel import IntelService


def test_qualys_xml_to_findings(settings):
    q = QualysClient(make_client(settings, settings.qualys_url, "demo", "demo", **{"X-Requested-With": "t"}))
    findings = q.findings()
    # one finding per (host, CVE): QIDs that map to two CVEs expand to two findings
    assert len(findings) == 32
    pay = [f for f in findings if f.host == "srv-pay-web-01" and f.qid == 99001]
    assert {f.cve for f in pay} == {"CVE-2021-41773", "CVE-2021-42013"}


def test_qualys_requires_header_and_auth(settings):
    c = make_client(settings, settings.qualys_url, "demo", "demo")
    assert c.get("/api/2.0/fo/asset/host/vm/detection/", params={"action": "list"}).status_code == 400
    c = make_client(settings, settings.qualys_url, "demo", "bad", **{"X-Requested-With": "t"})
    assert c.get("/api/2.0/fo/asset/host/vm/detection/", params={"action": "list"}).status_code == 401


def test_cmdb_paginates(settings):
    assets = CmdbClient(make_client(settings, settings.cmdb_url, "demo", "demo"), page_size=4).assets()
    assert len(assets) == 13
    a = assets["srv-pay-web-01"]
    assert a.criticality == 1 and a.internet_facing and len(a.software) == 3


def test_snapshot_intel(settings):
    intel, summary = IntelService(settings).gather(["CVE-2021-44228", "CVE-2024-38474"])
    assert intel["CVE-2021-44228"].kev and intel["CVE-2021-44228"].cvss == 10.0
    assert not intel["CVE-2024-38474"].kev and intel["CVE-2024-38474"].epss < 0.1
    assert summary["nvd"] == {"snapshot": 2}


@respx.mock
def test_auto_mode_falls_back_to_snapshot_when_apis_fail(settings, monkeypatch):
    monkeypatch.setenv("INTEL_MODE", "auto")
    from vuln_triage.config import get_settings

    respx.get(url__startswith="https://services.nvd.nist.gov").mock(return_value=httpx.Response(500))
    respx.get(url__startswith=EPSS_URL).mock(side_effect=httpx.ConnectError("offline"))
    respx.get(KEV_URL).mock(side_effect=httpx.ConnectError("offline"))
    svc = IntelService(get_settings())
    svc.nvd.min_interval = 0
    import vuln_triage.sources.nvd as nvd_mod
    monkeypatch.setattr(nvd_mod.time, "sleep", lambda _s: None)
    intel, summary = svc.gather(["CVE-2023-4966"])
    assert intel["CVE-2023-4966"].kev and summary["nvd"] == {"snapshot": 1} and summary["epss"] == "snapshot"


@respx.mock
def test_live_mode_uses_and_caches_apis(settings, monkeypatch):
    monkeypatch.setenv("INTEL_MODE", "live")
    from vuln_triage.config import get_settings

    nvd = respx.get(url__startswith="https://services.nvd.nist.gov").mock(return_value=httpx.Response(200, json={
        "vulnerabilities": [{"cve": {"id": "CVE-2099-1", "descriptions": [{"lang": "en", "value": "d"}],
                                     "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": 7.5}}]},
                                     "configurations": []}}]}))
    respx.get(url__startswith=EPSS_URL).mock(return_value=httpx.Response(200, json={
        "data": [{"cve": "CVE-2099-1", "epss": "0.42", "percentile": "0.9", "date": "2026-12-01"}]}))
    respx.get(KEV_URL).mock(return_value=httpx.Response(200, json={"catalogVersion": "x", "vulnerabilities": [
        {"cveID": "CVE-2099-1", "dateAdded": "2026-12-01", "knownRansomwareCampaignUse": "Unknown"}]}))
    svc = IntelService(get_settings())
    svc.nvd.min_interval = 0
    intel, summary = svc.gather(["CVE-2099-1"])
    assert intel["CVE-2099-1"].cvss == 7.5 and intel["CVE-2099-1"].epss == 0.42 and intel["CVE-2099-1"].kev
    assert summary["nvd"] == {"live": 1}
    _, summary2 = IntelService(get_settings()).gather(["CVE-2099-1"])
    assert summary2["nvd"] == {"cache": 1} and nvd.call_count == 1


def test_cwes_and_artifact_tag_loaded(settings):
    intel, _ = IntelService(settings).gather(["CVE-2024-3094", "CVE-2023-38545"])
    assert intel["CVE-2024-3094"].cwes == ["CWE-506"] and intel["CVE-2023-38545"].cwes == ["CWE-787"]
    assets = CmdbClient(make_client(settings, settings.cmdb_url, "demo", "demo")).assets()
    assert assets["srv-build-01"].produces_artifacts and not assets["srv-pay-web-01"].produces_artifacts


def test_cmdb_reads_real_servicenow_shape():
    """Real ServiceNow (sysparm_display_value=all) returns {"value", "display_value"} objects,
    and reference fields as sys_ids. The mock returns plain strings. Both must parse."""
    import json

    def sn(v, d=None):
        return {"value": v, "display_value": d if d is not None else v}

    server = {"sys_id": sn("abc"), "name": sn("srv-x"), "ip_address": sn("10.0.0.9"),
              "used_for": sn("production", "Production"), "u_business_criticality": sn("1 - most critical"),
              "internet_facing": sn("true"), "u_produces_artifacts": sn("false"),
              "support_group": sn("f00d", "Payments Platform")}
    sw = {"installed_on": sn("abc", "srv-x"), "display_name": sn("OpenSSL"), "version": sn("1.1.1k"),
          "u_cpe_product": sn("openssl:openssl")}

    def handler(request):
        table = request.url.path.rsplit("/", 1)[-1]
        assert request.url.params["sysparm_display_value"] == "all"
        return httpx.Response(200, json={"result": [server] if table == "cmdb_ci_server" else [sw]})

    c = CmdbClient(httpx.Client(base_url="https://dev.example", transport=httpx.MockTransport(handler)))
    a = c.assets()["srv-x"]
    assert (a.sys_id, a.environment, a.owner_group, a.criticality, a.internet_facing) == \
        ("abc", "Production", "Payments Platform", 1, True)
    assert a.software[0].cpe_product == "openssl:openssl" and a.software[0].version == "1.1.1k"


def test_jira_uses_search_jql_and_old_endpoint_is_gone(settings):
    from vuln_triage.integrations.jira import JiraClient

    http = make_client(settings, settings.jira_url, "demo", "demo")
    assert http.get("/rest/api/2/search", params={"jql": "x"}).status_code == 410  # as on Jira Cloud
    j = JiraClient(http, "VULN")
    key = j.create(summary="a ticket", description="d", priority="P1", labels=["vt", "asset-a"])["key"]
    assert [i["key"] for i in j.find_open(["vt", "asset-a"])] == [key]


def test_jira_drops_fields_not_on_create_screen():
    from vuln_triage.integrations.jira import JiraClient

    sent = []

    def handler(request):
        body = json.loads(request.content)["fields"]
        sent.append(body)
        if "duedate" in body:
            return httpx.Response(400, json={"errors": {"duedate": "Field 'duedate' cannot be set. It is not on the appropriate screen, or unknown."}})
        return httpx.Response(201, json={"id": "1", "key": "VULN-1"})

    import json
    j = JiraClient(httpx.Client(base_url="https://x.atlassian.net", transport=httpx.MockTransport(handler)), "VULN")
    out = j.create(summary="s", description="d", priority="P1", labels=[], due_date="2026-12-10")
    assert out["key"] == "VULN-1" and out["dropped_fields"] == ["duedate"]
    assert "duedate" not in sent[-1] and sent[-1]["priority"] == {"name": "Highest"}


def test_jira_other_errors_surface_message():
    import pytest as _pytest
    from vuln_triage.integrations.jira import JiraClient

    t = httpx.MockTransport(lambda r: httpx.Response(400, json={"errors": {"project": "valid project is required"}}))
    with _pytest.raises(httpx.HTTPStatusError, match="valid project is required"):
        JiraClient(httpx.Client(base_url="https://x", transport=t), "NOPE").create(
            summary="s", description="d", priority=None, labels=[])
