import pytest


@pytest.fixture(autouse=True)
def isolated_env(tmp_path, monkeypatch):
    """Every test gets its own data dir, offline intel and the template writer."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("TRIAGE_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("MOCK_JIRA_STORE", str(tmp_path / "data" / "mock_jira.json"))
    monkeypatch.setenv("INTEL_MODE", "snapshot")
    monkeypatch.setenv("LLM_PROVIDER", "template")
    monkeypatch.setenv("INTEGRATIONS", "embedded")
    monkeypatch.delenv("TRIAGE_TOKEN", raising=False)
    monkeypatch.delenv("MISTRAL_API_KEY", raising=False)
    yield


@pytest.fixture
def settings():
    from vuln_triage.config import get_settings

    return get_settings()


@pytest.fixture
def pipeline(settings):
    """(findings, assets, intel, scored, tasks) for the mock scan."""
    from vuln_triage.applicability import assess
    from vuln_triage.integrations import make_client
    from vuln_triage.integrations.cmdb import CmdbClient
    from vuln_triage.integrations.qualys import QualysClient
    from vuln_triage.scoring import score
    from vuln_triage.sources.intel import IntelService
    from vuln_triage.tasks import build_tasks

    s = settings
    findings = QualysClient(make_client(s, s.qualys_url, "demo", "demo", **{"X-Requested-With": "t"})).findings()
    assets = CmdbClient(make_client(s, s.cmdb_url, "demo", "demo")).assets()
    intel, _ = IntelService(s).gather([f.cve for f in findings])
    scored = [score(f, assess(f, assets.get(f.host), intel[f.cve]), intel[f.cve], assets.get(f.host)) for f in findings]
    return findings, assets, intel, scored, build_tasks(scored, assets, intel)
