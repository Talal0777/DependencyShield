"""The pipeline that ties the five steps together.

    Read  ->  Match  ->  Score  ->  Explain  ->  Show
  parser     osv/kev     risk     explain     cli / web

``scan()`` is the single entry point used by the CLI, the web dashboard and
the tests. Network clients are passed in, so tests can replace them with
fakes and never touch the internet.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from .cache import JsonCache
from .explain import explain_finding, summarise
from .graph import ROOT, EnvironmentIndex, PyPIIndex, build_graph, declared_from_environment
from .kev import KEVCatalog
from .models import DeclaredDependency, Finding, ScanResult
from .osv import OSVClient
from .parser import discover_dependency_files, parse_files, parse_pyproject_text, parse_requirements_text
from .risk import score_finding


@dataclass
class ScanOptions:
    mode: str = "auto"              # "environment", "pypi" or "auto"
    python: str | None = None       # venv folder or interpreter for environment mode
    offline: bool = False
    use_cache: bool = True
    cache_dir: str | None = None
    include_dev: bool = True


class ScanError(Exception):
    pass


def collect_declared(paths: list[str | Path], warnings: list[str]) -> tuple[list[DeclaredDependency], list[str]]:
    """Expand folders into dependency files and parse everything."""
    files: list[Path] = []
    for item in paths:
        item = Path(item)
        if item.is_dir():
            found = discover_dependency_files(item)
            if not found:
                warnings.append(f"No requirements*.txt or pyproject.toml found in {item}")
            files += found
        else:
            files.append(item)
    return parse_files(files, warnings), [str(f) for f in files]


def declared_from_text(text: str, filename: str, warnings: list[str]) -> list[DeclaredDependency]:
    """Used by the web dashboard for uploaded or pasted files."""
    if filename.endswith(".toml"):
        return parse_pyproject_text(text, source=filename, warnings=warnings)
    return parse_requirements_text(text, source=filename, warnings=warnings)


def scan(
    declared: list[DeclaredDependency] | None,
    sources: list[str],
    options: ScanOptions | None = None,
    project_name: str = "project",
    osv: OSVClient | None = None,
    kev: KEVCatalog | None = None,
    index=None,
    warnings: list[str] | None = None,
) -> ScanResult:
    options = options or ScanOptions()
    warnings = warnings if warnings is not None else []
    cache = JsonCache(options.cache_dir, enabled=options.use_cache)

    # ---- Step 1: Read (and resolve the full tree) ------------------------
    if index is None:
        mode = options.mode
        if mode == "auto":
            mode = "environment" if options.python else "pypi"
        if mode == "environment":
            index = EnvironmentIndex(options.python)
        else:
            index = PyPIIndex(cache=cache, offline=options.offline, warnings=warnings)
    mode_label = "environment" if isinstance(index, EnvironmentIndex) else getattr(index, "mode", "pypi")

    if not declared:
        if isinstance(index, EnvironmentIndex):
            declared = declared_from_environment(index)
            sources = sources or ["installed environment"]
        else:
            raise ScanError("No dependencies found. Give a requirements file, a pyproject.toml or a project folder.")

    if not options.include_dev:
        declared = [d for d in declared if d.usage.value == "production"]

    graph, nodes = build_graph(declared, index, project_name=project_name, warnings=warnings)
    if isinstance(index, PyPIIndex):
        ranged = [d.name for d in declared if not d.pinned_version and not d.direct_url]
        if ranged:
            shown = ", ".join(ranged[:5]) + (" ..." if len(ranged) > 5 else "")
            warnings.insert(0,
                f"{len(ranged)} package(s) use a version range instead of an exact '==' pin ({shown}). "
                "The scan checked the newest version that matches each range, which is usually the safest one. "
                "To check the versions you actually have installed, pin them with '==' "
                "(pip freeze > requirements.txt) or scan your virtual environment."
            )
    declared_map = {d.name: d for d in declared}

    # ---- Step 2: Match ---------------------------------------------------
    osv = osv or OSVClient(cache=cache, offline=options.offline)
    kev = kev or KEVCatalog.load(cache=cache, offline=options.offline)
    if not kev.available and kev.error:
        warnings.append(kev.error + " - exploitation status not checked")

    lookups = [(n.name, n.version) for n in nodes.values() if n.version]
    for n in nodes.values():
        if not n.version:
            warnings.append(f"{n.name}: version unknown, not checked for vulnerabilities")
    try:
        matches = osv.vulnerabilities_for(lookups)
    except Exception as exc:
        import requests

        if isinstance(exc, requests.RequestException):
            raise ScanError(
                "Could not reach the OSV database (api.osv.dev). Check your internet connection, "
                "or use --offline after one successful online scan."
            ) from exc
        raise ScanError(f"Vulnerability lookup failed: {exc}") from exc

    # ---- Steps 3 & 4: Score and explain -----------------------------------
    findings: list[Finding] = []
    for (name, version), vulns in matches.items():
        node = nodes[name]
        for vuln in vulns:
            hit = kev.lookup(vuln.cve_ids)
            finding = Finding(
                package=name, version=version, vulnerability=vuln, direct=node.direct,
                usage=node.usage, depth=node.depth, paths=node.paths, exploited=hit is not None,
                exploited_note=(
                    f"CISA lists {hit['cveID']} as exploited in the wild (added {hit.get('dateAdded', 'n/a')})."
                    if hit else None
                ),
            )
            findings.append(explain_finding(score_finding(finding), declared_map))

    findings.sort(key=lambda f: (-f.score, f.package, f.vulnerability.id))
    edges = [(a, b) for a, b in graph.edges if a != ROOT] + [(project_name, b) for a, b in graph.edges if a == ROOT]

    return ScanResult(
        project_name=project_name,
        sources=sources,
        mode=mode_label,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        packages=sorted(nodes.values(), key=lambda n: (n.depth, n.name)),
        findings=findings,
        summaries=summarise(findings, declared_map),
        edges=edges,
        warnings=list(dict.fromkeys(warnings)),
        kev_available=kev.available,
    )


def scan_paths(paths: list[str | Path], options: ScanOptions | None = None, project_name: str | None = None, **kwargs) -> ScanResult:
    """Convenience wrapper: scan files/folders on disk."""
    warnings: list[str] = []
    declared, files = collect_declared(paths, warnings) if paths else ([], [])
    if project_name is None:
        first = Path(paths[0]) if paths else Path.cwd()
        project_name = (first if first.is_dir() else first.parent).resolve().name or "project"
    return scan(declared, files, options, project_name=project_name, warnings=warnings, **kwargs)
