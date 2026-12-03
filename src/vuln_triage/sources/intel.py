"""Combine NVD + EPSS + KEV into one CveIntel per CVE.

Lookup order per source in "auto" mode: on-disk cache -> live API -> bundled
snapshot. Which one answered is recorded per CVE, so the report can say
exactly where each number came from.
"""

from __future__ import annotations

import hashlib
import json
from collections import Counter
from typing import Callable

import httpx

from ..config import Settings
from ..models import CveIntel
from . import nvd
from .cache import JsonCache
from .epss_kev import fetch_epss, fetch_kev, parse_epss, parse_kev


class IntelService:
    def __init__(self, settings: Settings, http: httpx.Client | None = None,
                 progress: Callable[[str], None] | None = None):
        self.s = settings
        self.http = http or httpx.Client(timeout=30, follow_redirects=True)
        self.cache = JsonCache(settings.cache_dir, settings.cache_ttl_hours)
        self.nvd = nvd.NvdClient(settings.nvd_api_key, self.http)
        self.progress = progress or (lambda _msg: None)
        self.fx = settings.fixtures_dir

    # ------------------------------------------------------------ snapshot
    def _snap_nvd(self, cve: str) -> dict | None:
        p = self.fx / "nvd" / f"{cve}.json"
        return json.loads(p.read_text("utf-8")) if p.exists() else None

    def _snap_epss(self) -> dict:
        p = self.fx / "epss.json"
        return json.loads(p.read_text("utf-8")) if p.exists() else {"data": []}

    def _snap_kev(self) -> dict:
        p = self.fx / "kev.json"
        return json.loads(p.read_text("utf-8")) if p.exists() else {"vulnerabilities": [], "covered_cves": []}

    # ------------------------------------------------------------ per source
    def _nvd(self, cve: str) -> tuple[dict | None, str]:
        mode = self.s.intel_mode
        if mode != "snapshot":
            cached = self.cache.get(f"nvd2_{cve}")
            if cached is not None:
                return cached, "cache"
            try:
                self.progress(f"NVD: fetching {cve}")
                raw = nvd.trim(self.nvd.fetch(cve))
                self.cache.put(f"nvd2_{cve}", raw)
                return raw, "live"
            except (httpx.HTTPError, RuntimeError):
                if mode == "live":
                    raise
        snap = self._snap_nvd(cve)
        return (snap, "snapshot") if snap else (None, "missing")

    def _epss(self, cves: list[str]) -> tuple[dict[str, dict], str]:
        mode = self.s.intel_mode
        if mode != "snapshot":
            key = "epss_" + hashlib.sha1(",".join(sorted(cves)).encode()).hexdigest()[:16]
            cached = self.cache.get(key)
            if cached is not None:
                return parse_epss(cached), "cache"
            try:
                self.progress(f"EPSS: fetching {len(cves)} scores")
                raw = fetch_epss(cves, self.http)
                self.cache.put(key, raw)
                return parse_epss(raw), "live"
            except httpx.HTTPError:
                if mode == "live":
                    raise
        return parse_epss(self._snap_epss()), "snapshot"

    def _kev(self) -> tuple[dict[str, dict], str, str, set[str] | None]:
        """Returns (entries, mode, catalog_version, covered). covered=None means full catalog."""
        mode = self.s.intel_mode
        if mode != "snapshot":
            cached = self.cache.get("kev_catalog")
            if cached is not None:
                return parse_kev(cached), "cache", cached.get("catalogVersion", "?"), None
            try:
                self.progress("KEV: downloading CISA catalog")
                raw = fetch_kev(self.http)
                self.cache.put("kev_catalog", raw)
                return parse_kev(raw), "live", raw.get("catalogVersion", "?"), None
            except httpx.HTTPError:
                if mode == "live":
                    raise
        snap = self._snap_kev()
        return parse_kev(snap), "snapshot", snap.get("catalogVersion", "?"), set(snap.get("covered_cves", []))

    # ------------------------------------------------------------ public
    def gather(self, cves: list[str]) -> tuple[dict[str, CveIntel], dict]:
        cves = sorted(set(cves))
        epss, epss_mode = self._epss(cves)
        kev, kev_mode, kev_version, kev_covered = self._kev()
        out: dict[str, CveIntel] = {}
        nvd_modes: Counter = Counter()
        unknown_kev: list[str] = []
        for cve in cves:
            raw, mode = self._nvd(cve)
            nvd_modes[mode] += 1
            fields = nvd.parse(raw) if raw else {}
            e = epss.get(cve, {})
            k = kev.get(cve, {})
            if kev_covered is not None and cve not in kev_covered:
                unknown_kev.append(cve)
            out[cve] = CveIntel(
                cve=cve, **fields, **e, **k,
                source_mode={"nvd": mode, "epss": epss_mode if e else "missing", "kev": kev_mode},
            )
        summary = {
            "nvd": dict(nvd_modes),
            "epss": epss_mode,
            "kev": kev_mode,
            "kev_catalog_version": kev_version,
            "kev_status_unknown": unknown_kev,
        }
        return out, summary
