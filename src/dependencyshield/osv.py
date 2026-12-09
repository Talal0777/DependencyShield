"""Step 2 - Match: look up each package version in the OSV database.

OSV (https://osv.dev) is Google's open vulnerability database. It aggregates
the PyPA advisory database and GitHub security advisories for PyPI, so a
single API covers the Python ecosystem.

API calls used
--------------
``POST /v1/querybatch``   which vulnerability IDs affect each name+version
``GET  /v1/vulns/{id}``   the full record for one vulnerability

Full records are cached on disk (keyed by ID and modification time).
"""

from __future__ import annotations

from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .cvss import base_score, severity_from_score
from .models import Vulnerability

OSV_API = "https://api.osv.dev/v1"
SEVERITY_LABELS = {"CRITICAL": "CRITICAL", "HIGH": "HIGH", "MODERATE": "MEDIUM", "MEDIUM": "MEDIUM", "LOW": "LOW"}


class OSVError(Exception):
    pass


class OSVClient:
    def __init__(self, session=None, cache=None, offline: bool = False, base_url: str = OSV_API):
        import requests

        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", "DependencyShield/1.0")
        self.cache = cache
        self.offline = offline
        self.base_url = base_url.rstrip("/")

    # -- raw API --------------------------------------------------------- #

    def query_ids(self, packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[dict]]:
        """Return {(name, version): [{"id":..., "modified":...}, ...]} for every package."""
        results: dict[tuple[str, str], list[dict]] = {}
        todo = []
        for name, version in packages:
            key = f"{canonicalize_name(name)}=={version}"
            cached = self.cache.get("osv-query", key, max_age=None if self.offline else 12 * 3600) if self.cache else None
            if cached is not None:
                results[(name, version)] = cached
            elif self.offline:
                raise OSVError(f"Offline mode: no cached OSV data for {key}. Run one online scan first.")
            else:
                todo.append((name, version))

        for start in range(0, len(todo), 500):
            chunk = todo[start:start + 500]
            pending = {
                i: {"package": {"name": n, "ecosystem": "PyPI"}, "version": v} for i, (n, v) in enumerate(chunk)
            }
            collected: dict[int, list[dict]] = {i: [] for i in pending}
            while pending:
                order = list(pending)
                response = self.session.post(
                    f"{self.base_url}/querybatch", json={"queries": [pending[i] for i in order]}, timeout=60
                )
                if response.status_code != 200:
                    raise OSVError(f"OSV querybatch failed: HTTP {response.status_code}")
                next_round = {}
                for i, result in zip(order, response.json().get("results", [])):
                    collected[i] += result.get("vulns", [])
                    token = result.get("next_page_token")
                    if token:
                        next_round[i] = {**pending[i], "page_token": token}
                pending = next_round
            for i, (name, version) in enumerate(chunk):
                results[(name, version)] = collected[i]
                if self.cache:
                    self.cache.set("osv-query", f"{canonicalize_name(name)}=={version}", collected[i])
        return results

    def get_record(self, vuln_id: str, modified: str | None = None) -> dict:
        key = f"{vuln_id}@{modified or ''}"
        if self.cache:
            cached = self.cache.get("osv-vuln", key)
            if cached is None and self.offline:
                cached = self.cache.get("osv-vuln", f"{vuln_id}@")
            if cached is not None:
                return cached
        if self.offline:
            raise OSVError(f"Offline mode: record {vuln_id} is not cached")
        response = self.session.get(f"{self.base_url}/vulns/{vuln_id}", timeout=30)
        if response.status_code != 200:
            raise OSVError(f"OSV record {vuln_id}: HTTP {response.status_code}")
        record = response.json()
        if self.cache:
            self.cache.set("osv-vuln", key, record)
            self.cache.set("osv-vuln", f"{vuln_id}@", record)
        return record

    # -- high level ------------------------------------------------------- #

    def vulnerabilities_for(self, packages: list[tuple[str, str]]) -> dict[tuple[str, str], list[Vulnerability]]:
        found = self.query_ids(packages)
        out: dict[tuple[str, str], list[Vulnerability]] = {}
        for (name, version), stubs in found.items():
            vulns = []
            for stub in stubs:
                record = self.get_record(stub["id"], stub.get("modified"))
                if record.get("withdrawn"):
                    continue  # the advisory was retracted
                vulns.append(to_vulnerability(record, name, version))
            out[(name, version)] = deduplicate(vulns)
        return out


# --------------------------------------------------------------------------- #
# Record conversion helpers (pure functions - easy to unit test)
# --------------------------------------------------------------------------- #

def _version(value: str) -> Version | None:
    try:
        return Version(value)
    except (InvalidVersion, TypeError):
        return None


def fixed_version_for(record: dict, package: str, installed: str) -> str | None:
    """Smallest 'fixed' version that is newer than the installed version.

    OSV describes affected versions as ranges of events, e.g.
    ``introduced: 0 -> fixed: 2.10.1`` and ``introduced: 3.0 -> fixed: 3.0.2``.
    We find the range that contains the installed version and return its fix.
    """
    current = _version(installed)
    if current is None:
        return None
    target = canonicalize_name(package)
    candidates: list[Version] = []
    for affected in record.get("affected", []):
        pkg = affected.get("package", {})
        if pkg.get("ecosystem", "PyPI") != "PyPI" or canonicalize_name(pkg.get("name", "")) != target:
            continue
        for rng in affected.get("ranges", []):
            if rng.get("type") not in ("ECOSYSTEM", "SEMVER"):
                continue
            introduced = None
            for event in rng.get("events", []):
                if "introduced" in event:
                    introduced = Version("0") if event["introduced"] == "0" else _version(event["introduced"])
                elif "fixed" in event:
                    fixed = _version(event["fixed"])
                    if fixed and introduced is not None and introduced <= current < fixed:
                        candidates.append(fixed)
                    introduced = None
    return str(min(candidates)) if candidates else None


def severity_of(record: dict) -> tuple[str, float | None, str | None]:
    """Return (label, cvss score, cvss vector) for an OSV record."""
    vector = None
    score = None
    for entry in record.get("severity", []) or []:
        if entry.get("type") in ("CVSS_V3", "CVSS_V31") and entry.get("score"):
            vector = entry["score"]
            score = base_score(vector)
            break
    label = (record.get("database_specific") or {}).get("severity")
    label = SEVERITY_LABELS.get(str(label).upper()) if label else None
    if not label:
        for affected in record.get("affected", []):
            ds = affected.get("database_specific") or {}
            if ds.get("severity"):
                label = SEVERITY_LABELS.get(str(ds["severity"]).upper())
                break
    if not label:
        label = severity_from_score(score)
        if label == "NONE":
            label = "LOW"
    return label, score, vector


def to_vulnerability(record: dict, package: str, installed: str) -> Vulnerability:
    label, score, vector = severity_of(record)
    summary = record.get("summary") or (record.get("details") or "").strip().split("\n")[0][:160]
    return Vulnerability(
        id=record["id"],
        summary=summary or record["id"],
        details=(record.get("details") or "").strip(),
        aliases=list(record.get("aliases", []) or []),
        severity=label,
        cvss_score=score,
        cvss_vector=vector,
        fixed_version=fixed_version_for(record, package, installed),
        references=[r.get("url") for r in record.get("references", []) if r.get("url")][:6],
        published=record.get("published"),
    )


def deduplicate(vulns: list[Vulnerability]) -> list[Vulnerability]:
    """OSV can return both a PYSEC and a GHSA record for the same issue. Keep one.

    Two records are the same issue when either lists the other's ID (or a CVE
    they share). Prefer the GHSA record because it usually has a severity label.
    """
    groups: list[list[Vulnerability]] = []
    for vuln in vulns:
        keys = {vuln.id, *vuln.aliases}
        for group in groups:
            if any(keys & {g.id, *g.aliases} for g in group):
                group.append(vuln)
                break
        else:
            groups.append([vuln])

    result = []
    for group in groups:
        group.sort(key=lambda v: (not v.id.startswith("GHSA"), v.severity == "UNKNOWN", v.id))
        best = group[0]
        for other in group[1:]:
            best.aliases = sorted({*best.aliases, other.id, *other.aliases} - {best.id})
            best.fixed_version = best.fixed_version or other.fixed_version
            if best.cvss_score is None:
                best.cvss_score, best.cvss_vector = other.cvss_score, other.cvss_vector
        result.append(best)
    return result
