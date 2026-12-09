"""Data models shared by every part of DependencyShield.

Everything the scanner produces is a plain dataclass, so a scan result can be
turned into JSON (for the API and reports) with ``dataclasses.asdict``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum


class Usage(str, Enum):
    """Where a dependency is used."""

    PRODUCTION = "production"
    DEVELOPMENT = "development"


class Priority(str, Enum):
    """Project-level priority assigned by the risk engine."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"

    @property
    def rank(self) -> int:
        return {"Critical": 4, "High": 3, "Medium": 2, "Low": 1}[self.value]


@dataclass
class DeclaredDependency:
    """A dependency the developer wrote down in a dependency file."""

    name: str                 # canonical name, e.g. "jinja2"
    specifier: str = ""       # e.g. "==2.10" or ">=1.0,<2"
    pinned_version: str | None = None
    usage: Usage = Usage.PRODUCTION
    source: str = ""          # file it came from, e.g. "requirements.txt"
    line: int | None = None
    extras: list[str] = field(default_factory=list)
    direct_url: str | None = None  # set for "name @ https://..." requirements


@dataclass
class PackageNode:
    """One installed (or resolved) package in the dependency graph."""

    name: str
    version: str | None
    direct: bool = False
    usage: Usage = Usage.PRODUCTION
    depth: int = 0                       # 1 = direct, 2 = dependency of a direct one ...
    paths: list[list[str]] = field(default_factory=list)  # root -> ... -> this package


@dataclass
class Vulnerability:
    """A known vulnerability record, simplified from the OSV schema."""

    id: str
    summary: str
    details: str = ""
    aliases: list[str] = field(default_factory=list)
    severity: str = "UNKNOWN"            # CRITICAL / HIGH / MEDIUM / LOW / UNKNOWN
    cvss_score: float | None = None
    cvss_vector: str | None = None
    fixed_version: str | None = None     # first release that fixes it for the installed version
    references: list[str] = field(default_factory=list)
    published: str | None = None

    @property
    def cve_ids(self) -> list[str]:
        ids = [a for a in self.aliases if a.upper().startswith("CVE-")]
        if self.id.upper().startswith("CVE-"):
            ids.insert(0, self.id)
        return ids


@dataclass
class RiskFactor:
    """One reason that moved the risk score up or down."""

    label: str
    points: int
    explanation: str


@dataclass
class Finding:
    """A vulnerability found in a specific package of this project."""

    package: str
    version: str | None
    vulnerability: Vulnerability
    direct: bool
    usage: Usage
    depth: int
    paths: list[list[str]]
    exploited: bool = False
    exploited_note: str | None = None
    score: int = 0
    priority: Priority = Priority.LOW
    factors: list[RiskFactor] = field(default_factory=list)
    explanation: str = ""
    reasons: list[str] = field(default_factory=list)
    recommendation: str = ""


@dataclass
class PackageSummary:
    """All findings for one package, rolled up for the dashboard table."""

    name: str
    version: str | None
    direct: bool
    usage: Usage
    depth: int
    paths: list[list[str]]
    findings: list[Finding]
    priority: Priority
    score: int
    exploited: bool
    fix_version: str | None
    recommendation: str


@dataclass
class ScanResult:
    """Everything one scan produced."""

    project_name: str
    sources: list[str]
    mode: str                              # "environment", "pypi" or "sample"
    scanned_at: str
    packages: list[PackageNode]
    findings: list[Finding]
    summaries: list[PackageSummary]
    edges: list[tuple[str, str]]
    warnings: list[str] = field(default_factory=list)
    kev_available: bool = True
    sample: bool = False

    @property
    def stats(self) -> dict[str, int]:
        return {
            "dependencies": len(self.packages),
            "direct": sum(1 for p in self.packages if p.direct),
            "transitive": sum(1 for p in self.packages if not p.direct),
            "vulnerable_packages": len(self.summaries),
            "vulnerabilities": len(self.findings),
            "high_priority": sum(
                1 for s in self.summaries if s.priority in (Priority.CRITICAL, Priority.HIGH)
            ),
            "fix_available": sum(1 for s in self.summaries if s.fix_version),
            "exploited": sum(1 for s in self.summaries if s.exploited),
        }
