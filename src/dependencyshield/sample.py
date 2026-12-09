"""Built-in sample data for demos and tests (no internet needed).

Everything here is HYPOTHETICAL. Package names (package-a ...), versions,
advisory IDs (DEMO-...) and CVE numbers (CVE-0000-...) are placeholders, so
no real package is ever shown as vulnerable. The records use the real OSV
JSON format, so the sample exercises the same code as a live scan.
"""

from __future__ import annotations

from .graph import IndexEntry
from .kev import KEVCatalog
from .models import DeclaredDependency, Usage
from .osv import deduplicate, to_vulnerability

SAMPLE_DECLARED = [
    DeclaredDependency("package-a", "==1.2.3", "1.2.3", Usage.PRODUCTION, "requirements.txt", 1),
    DeclaredDependency("package-c", "==3.4.0", "3.4.0", Usage.PRODUCTION, "requirements.txt", 2),
    DeclaredDependency("package-d", "==2.0.7", "2.0.7", Usage.PRODUCTION, "requirements.txt", 3),
    DeclaredDependency("package-e", "==5.1.0", "5.1.0", Usage.DEVELOPMENT, "requirements-dev.txt", 1),
]

SAMPLE_PACKAGES = {
    "package-a": IndexEntry("1.2.3", ["package-b>=0.9"]),
    "package-b": IndexEntry("0.9.1", ["package-g"]),
    "package-c": IndexEntry("3.4.0", []),
    "package-d": IndexEntry("2.0.7", ["package-g>=4", "package-i; extra == 'speedups'"]),
    "package-e": IndexEntry("5.1.0", ["package-h"]),
    "package-g": IndexEntry("4.2.0", []),
    "package-h": IndexEntry("1.0.0", []),
    "package-i": IndexEntry("0.3.0", []),
}


def _record(vid, pkg, summary, severity, vector, introduced, fixed, cve, details):
    events = [{"introduced": introduced}] + ([{"fixed": fixed}] if fixed else [])
    return {
        "id": vid,
        "summary": summary,
        "details": details,
        "aliases": [cve],
        "published": "2026-01-15T00:00:00Z",
        "modified": "2026-02-01T00:00:00Z",
        "database_specific": {"severity": severity},
        "severity": [{"type": "CVSS_V3", "score": vector}],
        "affected": [{"package": {"ecosystem": "PyPI", "name": pkg},
                      "ranges": [{"type": "ECOSYSTEM", "events": events}]}],
        "references": [{"type": "WEB", "url": "https://osv.dev/"}],
    }


SAMPLE_RECORDS = {
    "package-a": [_record(
        "DEMO-2026-0001", "package-a", "Path traversal in file upload handler (sample)", "HIGH",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "1.0.0", "1.2.5", "CVE-0000-0001",
        "Hypothetical advisory used for demonstration. Crafted file names let an attacker read files outside the upload folder.")],
    "package-b": [_record(
        "DEMO-2026-0002", "package-b", "Remote code execution through unsafe deserialisation (sample)", "CRITICAL",
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "0", "0.9.4", "CVE-0000-0002",
        "Hypothetical advisory used for demonstration. Untrusted input is deserialised without validation.")],
    "package-c": [
        _record("DEMO-2026-0003", "package-c", "Cross-site scripting in template filter (sample)", "MODERATE",
                "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "3.0.0", "3.4.2", "CVE-0000-0003",
                "Hypothetical advisory used for demonstration. A filter does not escape HTML in some cases."),
        _record("DEMO-2026-0004", "package-c", "Regular expression denial of service (sample)", "LOW",
                "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L", "0", None, "CVE-0000-0004",
                "Hypothetical advisory used for demonstration. A slow regular expression can be triggered with long input."),
    ],
    "package-h": [_record(
        "DEMO-2026-0005", "package-h", "Command injection in test runner plugin (sample)", "HIGH",
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H", "0", "1.0.3", "CVE-0000-0005",
        "Hypothetical advisory used for demonstration. A crafted config file can run shell commands.")],
}

SAMPLE_KEV = {"CVE-0000-0001": {"cveID": "CVE-0000-0001", "dateAdded": "2026-03-01",
                                "vulnerabilityName": "package-a path traversal (sample)"}}


class SampleIndex:
    label = "sample project"
    mode = "sample"

    def __init__(self, packages=None):
        from packaging.markers import default_environment

        self.entries = packages or SAMPLE_PACKAGES
        self.environment = default_environment()

    def get(self, name, specifier="", pinned=None):
        return self.entries.get(name)


class SampleOSV:
    """Behaves like OSVClient but answers from SAMPLE_RECORDS (or records you pass in)."""

    def __init__(self, records=None):
        self.records = records if records is not None else SAMPLE_RECORDS

    def vulnerabilities_for(self, packages):
        out = {}
        for name, version in packages:
            vulns = []
            for record in self.records.get(name, []):
                vuln = to_vulnerability(record, name, version)
                if vuln.fixed_version or _affected_without_fix(record, version):
                    vulns.append(vuln)
            out[(name, version)] = deduplicate(vulns)
        return out


def _affected_without_fix(record, version):
    from packaging.version import Version

    for affected in record["affected"]:
        for rng in affected["ranges"]:
            events = rng["events"]
            if len(events) == 1 and "introduced" in events[0]:
                start = events[0]["introduced"]
                return start == "0" or Version(version) >= Version(start)
    return False


def sample_kev() -> KEVCatalog:
    return KEVCatalog(dict(SAMPLE_KEV))


def run_sample_scan():
    from .scanner import scan

    result = scan(list(SAMPLE_DECLARED), ["requirements.txt", "requirements-dev.txt"],
                  project_name="my-app (sample data)", osv=SampleOSV(), kev=sample_kev(), index=SampleIndex())
    result.sample = True
    result.warnings.insert(0, "Sample data: every package, version and advisory in this report is hypothetical.")
    return result
