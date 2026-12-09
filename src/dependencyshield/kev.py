"""Known exploitation: the CISA Known Exploited Vulnerabilities (KEV) catalog.

CISA publishes a list of CVEs that have been exploited in the wild. If a
finding's CVE is in this list, the vulnerability is not just theoretical, so
the risk engine raises its priority.

The catalog is downloaded once and cached for 24 hours.
"""

from __future__ import annotations

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class KEVCatalog:
    def __init__(self, entries: dict[str, dict] | None = None, available: bool = True, error: str | None = None):
        self.entries = entries or {}
        self.available = available
        self.error = error

    @classmethod
    def load(cls, session=None, cache=None, offline: bool = False, url: str = KEV_URL) -> "KEVCatalog":
        data = None
        if cache:
            data = cache.get("kev", url, max_age=None if offline else 24 * 3600)
        if data is None and not offline:
            try:
                import requests

                session = session or requests.Session()
                response = session.get(url, timeout=30)
                response.raise_for_status()
                data = response.json()
                if cache:
                    cache.set("kev", url, data)
            except Exception as exc:
                stale = cache.get("kev", url) if cache else None
                if stale is None:
                    return cls(available=False, error=f"CISA KEV catalog unavailable: {exc}")
                data = stale
        if data is None:
            return cls(available=False, error="CISA KEV catalog not cached (offline mode)")
        entries = {item["cveID"].upper(): item for item in data.get("vulnerabilities", []) if item.get("cveID")}
        return cls(entries)

    def lookup(self, cve_ids: list[str]) -> dict | None:
        for cve in cve_ids:
            hit = self.entries.get(cve.upper())
            if hit:
                return hit
        return None
