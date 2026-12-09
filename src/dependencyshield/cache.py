"""A very small JSON file cache.

OSV records, PyPI metadata and the CISA KEV catalog are cached on disk so
that repeated scans are fast and a scan can run offline (``--offline``) once
the cache has been filled by an online scan.
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from pathlib import Path


def default_cache_dir() -> Path:
    override = os.environ.get("DEPENDENCYSHIELD_CACHE")
    if override:
        return Path(override)
    if os.name == "nt" and os.environ.get("LOCALAPPDATA"):
        return Path(os.environ["LOCALAPPDATA"]) / "DependencyShield" / "cache"
    return Path.home() / ".cache" / "dependencyshield"


class JsonCache:
    def __init__(self, directory: str | Path | None = None, enabled: bool = True):
        self.directory = Path(directory) if directory else default_cache_dir()
        self.enabled = enabled

    def _path(self, namespace: str, key: str) -> Path:
        digest = hashlib.sha256(key.encode("utf-8")).hexdigest()[:40]
        return self.directory / namespace / f"{digest}.json"

    def get(self, namespace: str, key: str, max_age: float | None = None):
        """Return the cached value, or None if missing or older than max_age seconds."""
        if not self.enabled:
            return None
        path = self._path(namespace, key)
        if not path.exists():
            return None
        if max_age is not None and time.time() - path.stat().st_mtime > max_age:
            return None
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return None

    def set(self, namespace: str, key: str, value) -> None:
        if not self.enabled:
            return
        path = self._path(namespace, key)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_suffix(".tmp")
            tmp.write_text(json.dumps(value), encoding="utf-8")
            tmp.replace(path)
        except OSError:
            pass  # a cache that cannot be written should never break a scan

    def clear(self) -> int:
        removed = 0
        if self.directory.exists():
            for file in self.directory.rglob("*.json"):
                file.unlink(missing_ok=True)
                removed += 1
        return removed
