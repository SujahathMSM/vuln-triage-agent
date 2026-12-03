"""Settings, read from environment variables (or a .env file in the working dir)."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


def _load_dotenv(path: Path = Path(".env")) -> None:
    if not path.exists():
        return
    for line in path.read_text("utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


@dataclass
class Settings:
    data_dir: Path = field(default_factory=lambda: Path(_env("TRIAGE_DATA_DIR", "data")))

    # "embedded": call the mock APIs in-process (one command, no server to start).
    # "http": call real URLs below (start `mock-enterprise`, or point at real systems).
    integrations: str = field(default_factory=lambda: _env("INTEGRATIONS", "embedded"))
    qualys_url: str = field(default_factory=lambda: _env("QUALYS_URL", "http://127.0.0.1:8100"))
    qualys_user: str = field(default_factory=lambda: _env("QUALYS_USER", "demo"))
    qualys_pass: str = field(default_factory=lambda: _env("QUALYS_PASS", "demo"))
    cmdb_url: str = field(default_factory=lambda: _env("CMDB_URL", "http://127.0.0.1:8100"))
    cmdb_user: str = field(default_factory=lambda: _env("CMDB_USER", "demo"))
    cmdb_pass: str = field(default_factory=lambda: _env("CMDB_PASS", "demo"))
    jira_url: str = field(default_factory=lambda: _env("JIRA_URL", "http://127.0.0.1:8100"))
    jira_user: str = field(default_factory=lambda: _env("JIRA_USER", "demo"))
    jira_pass: str = field(default_factory=lambda: _env("JIRA_PASS", "demo"))
    jira_project: str = field(default_factory=lambda: _env("JIRA_PROJECT", "VULN"))

    # Threat intel: "auto" tries the live APIs and falls back to the bundled snapshot.
    intel_mode: str = field(default_factory=lambda: _env("INTEL_MODE", "auto"))
    nvd_api_key: str = field(default_factory=lambda: _env("NVD_API_KEY"))
    cache_ttl_hours: int = field(default_factory=lambda: int(_env("CACHE_TTL_HOURS", "24")))

    # LLM: "auto" uses Mistral when MISTRAL_API_KEY is set, otherwise the template drafter.
    llm_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "auto"))
    mistral_api_key: str = field(default_factory=lambda: _env("MISTRAL_API_KEY"))
    mistral_model: str = field(default_factory=lambda: _env("MISTRAL_MODEL", "mistral-small-latest"))
    # Reasoning models (e.g. Mistral Large 4) think at "high" unless told otherwise. Ticket text
    # doesn't need deep reasoning. Empty = don't send the parameter (for models that reject it).
    mistral_reasoning_effort: str = field(default_factory=lambda: _env("MISTRAL_REASONING_EFFORT", "low"))
    llm_timeout_s: float = field(default_factory=lambda: float(_env("LLM_TIMEOUT_S", "180")))
    llm_concurrency: int = field(default_factory=lambda: int(_env("LLM_CONCURRENCY", "4")))

    @property
    def db_path(self) -> Path:
        return self.data_dir / "triage.db"

    @property
    def checkpoint_path(self) -> Path:
        return self.data_dir / "checkpoints.db"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def fixtures_dir(self) -> Path:
        return Path(__file__).resolve().parents[2] / "fixtures"


def get_settings() -> Settings:
    _load_dotenv()
    s = Settings()
    s.data_dir.mkdir(parents=True, exist_ok=True)
    os.environ.setdefault("MOCK_JIRA_STORE", str(s.data_dir / "mock_jira.json"))
    return s
