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
