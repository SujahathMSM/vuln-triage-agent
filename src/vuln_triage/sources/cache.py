"""Tiny on-disk JSON cache with a time-to-live."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path


class JsonCache:
    def __init__(self, root: Path, ttl_hours: int):
        self.root = root
        self.ttl = ttl_hours * 3600
        root.mkdir(parents=True, exist_ok=True)

    def _path(self, key: str) -> Path:
        return self.root / (re.sub(r"[^A-Za-z0-9_.-]", "_", key) + ".json")

    def get(self, key: str):
        p = self._path(key)
        if not p.exists() or time.time() - p.stat().st_mtime > self.ttl:
            return None
        return json.loads(p.read_text("utf-8"))

    def put(self, key: str, value) -> None:
        self._path(key).write_text(json.dumps(value), "utf-8")
