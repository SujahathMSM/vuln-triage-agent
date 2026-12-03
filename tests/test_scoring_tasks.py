from vuln_triage.models import Applicability, Asset, CveIntel, Finding
from vuln_triage.scoring import POLICY, score


def _f():
    return Finding(finding_id="h:1:C", host="h", ip="1.1.1.1", qid=1, qid_title="t", cve="C",
                   detection_type="Confirmed", scanner_severity=5)


def _a(crit=1, internet=False):
    return Asset(sys_id="s", name="h", ip="1.1.1.1", environment="Production", criticality=crit,
                 internet_facing=internet, owner_group="g")


AFFECTED = Applicability(status="affected", reason="r")


def test_kev_on_internet_facing_is_always_p1():
    intel = CveIntel(cve="C", kev=True, cvss=3.0)
    s = score(_f(), AFFECTED, intel, _a(crit=4, internet=True))
    assert s.priority == "P1" and "override_kev_internet_facing" in s.rules_fired


def test_severity_is_not_likelihood():
    """CVSS 9.8 with tiny EPSS on an internal low-value box should not be urgent."""
    s = score(_f(), AFFECTED, CveIntel(cve="C", cvss=9.8, epss=0.003), _a(crit=4))
    assert s.priority == "P4"


def test_not_affected_gets_no_priority():
    s = score(_f(), Applicability(status="not_affected", reason="r"), CveIntel(cve="C", kev=True), _a())
    assert s.priority is None and s.score == 0


def test_missing_data_is_conservative():
    s = score(_f(), Applicability(status="asset_unknown", reason="r"), CveIntel(cve="C"), None)
    assert s.breakdown["cvss"] == POLICY["cvss_unknown"]
    assert s.breakdown["criticality"] == POLICY["criticality_unknown"]
    assert {"cvss_unknown_assumed_high", "asset_not_in_cmdb", "no_epss_data"} <= set(s.rules_fired)


def test_task_grouping(pipeline):
    findings, _assets, _intel, _scored, tasks = pipeline
    assert len(findings) == 32
    kinds = [t.kind for t in tasks]
    assert kinds.count("false_positive") == 2 and kinds.count("cmdb_gap") == 1
    apache = next(t for t in tasks if t.host == "srv-pay-web-01" and t.product == "apache:http_server")
    assert apache.priority == "P1" and apache.target_version == "2.4.60" and len(apache.cves) == 4
    # patches first, sorted by priority; false positives last
    assert tasks[0].priority == "P1" and tasks[-1].kind == "false_positive"
    assert [t.task_id for t in tasks] == [f"T{i:02d}" for i in range(1, len(tasks) + 1)]


def test_same_kev_cve_ranks_lower_on_test_box(pipeline):
    *_, scored, _tasks = pipeline
    by = {(s.finding.host, s.finding.cve): s for s in scored}
    prod = by[("srv-pay-web-01", "CVE-2021-41773")]
    test = by[("srv-test-web-01", "CVE-2021-41773")]
    assert prod.priority == "P1" and test.priority == "P2" and prod.score > test.score


def test_backdoor_on_build_host_is_p1_but_ordinary_bug_is_not(pipeline):
    """xz (CWE-506, planted backdoor) and curl CVE-2023-38545 (CWE-787) score identically on the
    build server. Only the backdoor should be escalated: the host tag alone can't tell them apart."""
    *_, scored, tasks = pipeline
    by = {(s.finding.host, s.finding.cve): s for s in scored}
    xz, curl = by[("srv-build-01", "CVE-2024-3094")], by[("srv-build-01", "CVE-2023-38545")]
    assert xz.score == curl.score
    assert xz.priority == "P1" and "override_compromise_on_artifact_producer" in xz.rules_fired
    assert curl.priority == "P3"
    xz_task = next(t for t in tasks if "CVE-2024-3094" in t.cves)
    assert any("treat as a compromise" in f for f in xz_task.analyst_flags)


def test_backdoor_elsewhere_is_flagged_but_not_overridden():
    intel = CveIntel(cve="C", cvss=10.0, epss=0.9, cwes=["CWE-506"])
    s = score(_f(), AFFECTED, intel, _a(crit=3))
    assert "embedded_malicious_code" in s.rules_fired and s.priority == "P3"
