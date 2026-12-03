import pytest

from vuln_triage.applicability import assess
from vuln_triage.models import Asset, CpeRange, CveIntel, Finding, Software
from vuln_triage.tasks import safe_target
from vuln_triage.versions import V, in_range


@pytest.mark.parametrize("lo,hi", [
    ("1.1.1k", "1.1.1n"), ("1.1.1n", "1.1.1x"), ("1.1.1", "1.1.1a"),
    ("9.3p1", "9.8"), ("9.8", "9.8p1"), ("13.1-48.47", "13.1-49.15"),
    ("2.4.49", "2.4.60"), ("2.9", "2.10"), ("10.2.7", "10.2.7-h1"), ("2022.1.5", "2022.1.6"),
])
def test_version_order(lo, hi):
    assert V(lo) < V(hi)


def test_in_range_bounds():
    assert in_range("5.17.5", start_incl="5.17.0", end_excl="5.17.6")
    assert not in_range("5.17.6", start_incl="5.17.0", end_excl="5.17.6")
    assert in_range("9.8", start_incl="8.6", end_incl="9.8")
    assert not in_range("9.8p1", start_incl="8.6", end_incl="9.8")


def _finding(host="h1", cve="CVE-1"):
    return Finding(finding_id=f"{host}:1:{cve}", host=host, ip="10.0.0.1", qid=1, qid_title="t", cve=cve,
                   detection_type="Confirmed", scanner_severity=5)


def _asset(product, version):
    return Asset(sys_id="x", name="h1", ip="10.0.0.1", environment="Production", criticality=1,
                 internet_facing=True, owner_group="g", software=[Software(name="X", cpe_product=product, version=version)])


def test_affected_gives_fix_version():
    intel = CveIntel(cve="CVE-1", affected=[CpeRange(cpe_product="a:b", version="*", start_incl="5.17.0", end_excl="5.17.6")])
    a = assess(_finding(), _asset("a:b", "5.17.5"), intel)
    assert a.status == "affected" and a.fixed_in == "5.17.6"


def test_patched_host_is_false_positive():
    intel = CveIntel(cve="CVE-1", affected=[CpeRange(cpe_product="a:b", version="2.4.49")])
    assert assess(_finding(), _asset("a:b", "2.4.62"), intel).status == "not_affected"


def test_exact_cpe_with_hotfix_update():
    intel = CveIntel(cve="CVE-1", affected=[CpeRange(cpe_product="p:os", version="10.2.7", update="h1")])
    assert assess(_finding(), _asset("p:os", "10.2.7-h1"), intel).status == "affected"
    assert assess(_finding(), _asset("p:os", "10.2.7-h8"), intel).status == "not_affected"


def test_unknown_asset_and_missing_product():
    intel = CveIntel(cve="CVE-1", affected=[CpeRange(cpe_product="a:b", version="*")])
    assert assess(_finding(), None, intel).status == "asset_unknown"
    assert assess(_finding(), _asset("other:thing", "1.0"), intel).status == "unverified"
    assert assess(_finding(), _asset("a:b", "1.0"), CveIntel(cve="CVE-1")).status == "unverified"


def test_safe_target_refuses_partial_fix(pipeline):
    """OpenSSH 9.6 fixes Terrapin but not regreSSHion (<= 9.8): no target must be suggested."""
    *_, intel, _scored, _tasks = pipeline
    cves = ["CVE-2023-48795", "CVE-2023-51385", "CVE-2024-6387"]
    target, still = safe_target("openbsd:openssh", ["9.6"], cves, intel)
    assert target is None and still == ["CVE-2024-6387"]


def test_safe_target_covers_exact_version_cves(pipeline):
    *_, intel, _scored, _tasks = pipeline
    cves = ["CVE-2021-41773", "CVE-2021-42013", "CVE-2023-31122", "CVE-2024-38474"]
    assert safe_target("apache:http_server", ["2.4.58", "2.4.60"], cves, intel) == ("2.4.60", [])
    # 2.4.58 is still vulnerable to CVE-2024-38474, so the smallest safe target is 2.4.60
