"""Step 4 - Explain: turn a scored finding into plain language.

Every sentence here is built from facts the scanner actually knows (where
the package was declared, its path, CISA KEV status, the fixed version). The
tool never claims more than that - for example it says "you declared this
package", not "your code calls this function".
"""

from __future__ import annotations

from packaging.version import InvalidVersion, Version

from .models import DeclaredDependency, Finding, PackageSummary, Priority, Usage


def path_text(path: list[str]) -> str:
    return " → ".join(path)


def explain_finding(finding: Finding, declared: dict[str, DeclaredDependency]) -> Finding:
    vuln = finding.vulnerability
    reasons: list[str] = []

    if finding.direct:
        source = declared[finding.package].source if finding.package in declared else "your dependency files"
        reasons.append(f"You declared this package directly in {source}.")
    else:
        via = path_text(finding.paths[0]) if finding.paths else finding.package
        reasons.append(f"Nobody installed it on purpose: it arrives through {via}.")

    if finding.usage == Usage.PRODUCTION:
        reasons.append("It is used in production, not only in tests.")
    else:
        reasons.append("It is only used for development or testing, which lowers exposure.")

    if finding.exploited:
        reasons.append(finding.exploited_note or "Exploitation has been reported publicly (CISA KEV).")
    else:
        reasons.append("No exploitation is recorded in the CISA KEV catalog.")

    if vuln.fixed_version:
        reasons.append(f"A fixed version is already released: {vuln.fixed_version}.")
    else:
        reasons.append("No fixed version has been released for this issue yet.")

    kind = "direct" if finding.direct else "transitive"
    use = "production" if finding.usage == Usage.PRODUCTION else "development"
    extras = []
    if finding.exploited:
        extras.append("known to be exploited")
    if vuln.fixed_version:
        extras.append("fix available")
    tail = f" ({', '.join(extras)})" if extras else ""
    finding.explanation = (
        f"{finding.priority.value} priority: {vuln.severity.lower()} severity issue in a {kind} "
        f"{use} dependency{tail}."
    )
    finding.reasons = reasons
    finding.recommendation = _recommend(finding.package, finding.version, vuln.fixed_version,
                                        finding.direct, finding.paths, declared)
    return finding


def _recommend(package, version, fix, direct, paths, declared) -> str:
    if not fix:
        return (f"No fixed release of {package} exists yet. Read the advisory for workarounds, "
                f"limit how the package is used, or consider an alternative package.")
    if direct:
        source = declared[package].source if package in declared else "your requirements file"
        return f"Upgrade {package} from {version} to {fix} or later (update the pin in {source}) and re-run the scan."
    parent = paths[0][0] if paths and paths[0] else None
    if parent and parent != package:
        return (f"Upgrade {package} to {fix} or later. It is pulled in by {parent}: upgrade {parent} first and re-scan; "
                f"if that is not enough, add '{package}>={fix}' to your requirements file.")
    return f"Upgrade {package} to {fix} or later."


def _max_version(values):
    best = None
    for value in values:
        try:
            v = Version(value)
        except (InvalidVersion, TypeError):
            continue
        if best is None or v > best:
            best = v
    return str(best) if best else None


def summarise(findings: list[Finding], declared: dict[str, DeclaredDependency]) -> list[PackageSummary]:
    """Roll findings up to one row per package, sorted by project priority."""
    by_package: dict[str, list[Finding]] = {}
    for f in findings:
        by_package.setdefault(f.package, []).append(f)

    summaries = []
    for name, items in by_package.items():
        items.sort(key=lambda f: (-f.score, f.vulnerability.id))
        top = items[0]
        fixes = [f.vulnerability.fixed_version for f in items]
        known = [x for x in fixes if x]
        fix = _max_version(known)
        recommendation = _recommend(name, top.version, fix, top.direct, top.paths, declared)
        unfixed = len(fixes) - len(known)
        if fix and unfixed:
            recommendation += f" Note: {unfixed} of {len(fixes)} issues have no fixed release yet."
        elif len(items) > 1 and fix:
            recommendation += f" Version {fix} fixes all {len(items)} issues found."
        summaries.append(PackageSummary(
            name=name, version=top.version, direct=top.direct, usage=top.usage, depth=top.depth,
            paths=top.paths, findings=items, priority=top.priority, score=top.score,
            exploited=any(f.exploited for f in items), fix_version=fix, recommendation=recommendation,
        ))
    summaries.sort(key=lambda s: (-s.priority.rank, -s.score, s.name))
    return summaries


PRIORITY_ORDER = [Priority.CRITICAL, Priority.HIGH, Priority.MEDIUM, Priority.LOW]
