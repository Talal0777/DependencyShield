"""Build the dependency graph: which package brought in which.

Two ways to find the transitive dependencies:

``EnvironmentIndex`` (most accurate)
    Reads what is really installed in a Python environment (a virtualenv or
    the current interpreter) using ``importlib.metadata``. Use this after
    ``pip install -r requirements.txt``.

``PyPIIndex`` (no install needed)
    Reads each package's declared requirements from the PyPI JSON API and
    picks the newest release that satisfies the constraint. This is an
    approximation of pip's resolver and is labelled as such in the report.

Both give the graph builder the same two answers for any package name:
its version, and the requirement strings it declares.
"""

from __future__ import annotations

import json
import subprocess
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path

import networkx as nx
from packaging.markers import default_environment
from packaging.requirements import InvalidRequirement, Requirement
from packaging.specifiers import SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from .models import DeclaredDependency, PackageNode, Usage

ROOT = "__project__"
TOOLING = {"pip", "setuptools", "wheel", "distribute", "pkg-resources"}


@dataclass
class IndexEntry:
    version: str | None
    requires: list[str]


# --------------------------------------------------------------------------- #
# Environment index
# --------------------------------------------------------------------------- #

_ENV_DUMP_SCRIPT = r"""
import json, os, platform, sys
from importlib import metadata

def fmt(info):
    v = "%d.%d.%d" % (info.major, info.minor, info.micro)
    if info.releaselevel != "final":
        v += info.releaselevel[0] + str(info.serial)
    return v

packages = {}
for dist in metadata.distributions():
    name = dist.metadata.get("Name")
    if name and name not in packages:
        packages[name] = {"version": dist.version, "requires": list(dist.requires or [])}

env = {
    "implementation_name": sys.implementation.name,
    "implementation_version": fmt(sys.implementation.version),
    "os_name": os.name,
    "platform_machine": platform.machine(),
    "platform_release": platform.release(),
    "platform_system": platform.system(),
    "platform_version": platform.version(),
    "python_full_version": platform.python_version(),
    "platform_python_implementation": platform.python_implementation(),
    "python_version": ".".join(platform.python_version_tuple()[:2]),
    "sys_platform": sys.platform,
}
print(json.dumps({"packages": packages, "env": env}))
"""


def find_python(venv_or_python: str | Path) -> Path:
    """Accept a virtualenv folder or a python executable and return the executable."""
    path = Path(venv_or_python)
    if path.is_file():
        return path
    for candidate in (path / "Scripts" / "python.exe", path / "bin" / "python", path / "bin" / "python3"):
        if candidate.exists():
            return candidate
    raise FileNotFoundError(f"No Python interpreter found in {path}")


class EnvironmentIndex:
    """Packages that are actually installed in a Python environment."""

    label = "installed environment"

    def __init__(self, python: str | Path | None = None, dump: dict | None = None):
        if dump is None:
            exe = str(find_python(python)) if python else sys.executable
            completed = subprocess.run(
                [exe, "-c", _ENV_DUMP_SCRIPT], capture_output=True, text=True, timeout=120
            )
            if completed.returncode != 0:
                raise RuntimeError(f"Could not read environment {exe}: {completed.stderr.strip()}")
            dump = json.loads(completed.stdout)
        self.environment = dump.get("env") or default_environment()
        self.entries = {
            canonicalize_name(name): IndexEntry(info["version"], info.get("requires", []))
            for name, info in dump["packages"].items()
        }

    def get(self, name: str, specifier: str = "", pinned: str | None = None) -> IndexEntry | None:
        return self.entries.get(canonicalize_name(name))

    def top_level(self) -> list[str]:
        """Installed packages that nothing else depends on (used when no files were given)."""
        required = set()
        for entry in self.entries.values():
            for item in entry.requires:
                try:
                    required.add(canonicalize_name(Requirement(item).name))
                except InvalidRequirement:
                    pass
        return sorted(n for n in self.entries if n not in required and n not in TOOLING)


# --------------------------------------------------------------------------- #
# PyPI index
# --------------------------------------------------------------------------- #

class PyPIIndex:
    """Resolve versions and requirements from the PyPI JSON API."""

    label = "PyPI metadata (approximate resolution)"
    base_url = "https://pypi.org/pypi"

    def __init__(self, session=None, cache=None, offline: bool = False, warnings: list[str] | None = None):
        import requests

        self.session = session or requests.Session()
        self.cache = cache
        self.offline = offline
        self.warnings = warnings if warnings is not None else []
        self.environment = default_environment()
        self._chosen: dict[str, IndexEntry | None] = {}

    def _fetch(self, url: str):
        if self.cache:
            cached = self.cache.get("pypi", url, max_age=7 * 24 * 3600 if not self.offline else None)
            if cached is not None:
                return cached
        if self.offline:
            return None
        response = self.session.get(url, timeout=20)
        if response.status_code == 404:
            return None
        response.raise_for_status()
        data = response.json()
        slim = {"info": {"requires_dist": data["info"].get("requires_dist") or [],
                         "version": data["info"].get("version")}}
        if "releases" in data:
            slim["releases"] = {
                version: {
                    "yanked": bool(files) and all(f.get("yanked") for f in files),
                    "requires_python": next((f.get("requires_python") for f in files if f.get("requires_python")), None),
                    "has_files": bool(files),
                }
                for version, files in data["releases"].items()
            }
        if self.cache:
            self.cache.set("pypi", url, slim)
        return slim

    def _pick_version(self, name: str, specifier: str) -> str | None:
        data = self._fetch(f"{self.base_url}/{name}/json")
        if not data:
            return None
        spec = SpecifierSet(specifier or "")
        python = Version(self.environment["python_full_version"].split("+")[0])
        candidates = []
        for raw, info in data.get("releases", {}).items():
            try:
                version = Version(raw)
            except InvalidVersion:
                continue
            if version.is_prerelease or info.get("yanked") or not info.get("has_files"):
                continue
            if not spec.contains(version):
                continue
            rp = info.get("requires_python")
            if rp:
                try:
                    if python not in SpecifierSet(rp):
                        continue
                except Exception:
                    pass
            candidates.append(version)
        return str(max(candidates)) if candidates else None

    def get(self, name: str, specifier: str = "", pinned: str | None = None) -> IndexEntry | None:
        name = canonicalize_name(name)
        if name in self._chosen:
            return self._chosen[name]
        try:
            version = pinned or self._pick_version(name, specifier)
            if version is None:
                self.warnings.append(f"PyPI: no release of {name} matches '{specifier or 'any'}'")
                self._chosen[name] = None
                return None
            data = self._fetch(f"{self.base_url}/{name}/{version}/json")
            requires = data["info"]["requires_dist"] if data else []
            if data is None:
                self.warnings.append(f"PyPI: metadata for {name} {version} not available")
            entry = IndexEntry(version, requires)
        except Exception as exc:  # network problems should not kill the whole scan
            self.warnings.append(f"PyPI lookup failed for {name}: {exc}")
            entry = IndexEntry(pinned, [])
        self._chosen[name] = entry
        return entry


# --------------------------------------------------------------------------- #
# Graph construction
# --------------------------------------------------------------------------- #

def _differs(a: str, b: str) -> bool:
    try:
        return Version(a) != Version(b)
    except InvalidVersion:
        return a != b


def _applies(req: Requirement, environment: dict, extras: set[str]) -> bool:
    if req.marker is None:
        return True
    for extra in extras | {""}:
        env = dict(environment)
        env["extra"] = extra
        try:
            if req.marker.evaluate(env):
                return True
        except Exception:
            return False
    return False


def build_graph(
    declared: list[DeclaredDependency],
    index,
    project_name: str = "project",
    warnings: list[str] | None = None,
    max_paths: int = 5,
) -> tuple[nx.DiGraph, dict[str, PackageNode]]:
    """Walk from the declared dependencies down through everything they require."""
    warnings = warnings if warnings is not None else []
    graph = nx.DiGraph()
    graph.add_node(ROOT, label=project_name)
    environment = getattr(index, "environment", default_environment())

    # Breadth-first walk. Each queue item: (package name, extras requested, specifier, pinned)
    queue: deque[tuple[str, set[str], str, str | None]] = deque()
    extras_seen: dict[str, set[str]] = {}
    versions: dict[str, str | None] = {}

    declared_names = {d.name for d in declared}
    missing: set[str] = set()
    for dep in declared:
        graph.add_edge(ROOT, dep.name)
        if dep.direct_url and isinstance(index, PyPIIndex):
            # Installed from a private URL: a public PyPI package with the same name is a
            # different project (the "dependency confusion" trap), so never look it up there.
            versions[dep.name] = None
            warnings.append(
                f"{dep.name} is installed from a URL, so it was not looked up on PyPI; "
                "scan with --venv to check the installed version"
            )
            continue
        queue.append((dep.name, set(dep.extras), dep.specifier, dep.pinned_version))

    while queue:
        name, extras, specifier, pinned = queue.popleft()
        previous = extras_seen.get(name)
        if previous is not None and extras <= previous:
            continue
        new_extras = extras - (previous or set())
        extras_seen[name] = (previous or set()) | extras
        first_visit = previous is None

        entry = index.get(name, specifier, pinned)
        if entry is None:
            if first_visit and name not in declared_names:
                # Required by another package but not present (e.g. an optional extra): leave it out.
                graph.remove_node(name)
                missing.add(name)
                warnings.append(f"{name} is required by another package but was not found in the {index.label}; skipped")
            elif first_visit:
                if pinned:
                    versions[name] = pinned
                    warnings.append(f"{name} is declared but was not found in the {index.label}; using declared version {pinned}")
                else:
                    versions[name] = None
                    warnings.append(f"{name} is declared but its version could not be determined")
            continue
        if first_visit:
            versions[name] = entry.version
            if pinned and entry.version and _differs(pinned, entry.version):
                warnings.append(f"{name}: declared =={pinned} but {entry.version} is installed; scanning {entry.version}")

        active_extras = extras_seen[name] if first_visit else new_extras
        for item in entry.requires:
            try:
                req = Requirement(item)
            except InvalidRequirement:
                continue
            uses_extra = req.marker is not None and "extra" in str(req.marker)
            if not first_visit and not uses_extra:
                continue  # already processed the unconditional requirements
            if not _applies(req, environment, active_extras if uses_extra else set()):
                continue
            child = canonicalize_name(req.name)
            if child in missing:
                continue
            graph.add_edge(name, child)
            queue.append((child, set(req.extras), str(req.specifier), None))

    nodes = _describe_nodes(graph, declared, versions, max_paths)

    if isinstance(index, EnvironmentIndex):
        unreachable = [n for n in index.entries if n not in nodes and n not in TOOLING]
        if unreachable:
            warnings.append(
                f"{len(unreachable)} installed package(s) are not reachable from the declared dependencies and were not scanned"
            )
    return graph, nodes


def _describe_nodes(graph, declared, versions, max_paths) -> dict[str, PackageNode]:
    direct = {d.name: d for d in declared}
    depth = nx.single_source_shortest_path_length(graph, ROOT)

    production_roots = [d.name for d in declared if d.usage == Usage.PRODUCTION]
    production = set()
    for start in production_roots:
        production |= {start} | nx.descendants(graph, start)

    nodes: dict[str, PackageNode] = {}
    for name in graph.nodes:
        if name == ROOT:
            continue
        paths = []
        for path in nx.all_shortest_paths(graph, ROOT, name):
            paths.append(path[1:])
            if len(paths) >= max_paths:
                break
        nodes[name] = PackageNode(
            name=name,
            version=versions.get(name),
            direct=name in direct,
            usage=Usage.PRODUCTION if name in production else Usage.DEVELOPMENT,
            depth=depth.get(name, 0),
            paths=paths,
        )
    return nodes


def declared_from_environment(index: EnvironmentIndex) -> list[DeclaredDependency]:
    """When no dependency file is given, treat the environment's top-level packages as direct."""
    return [
        DeclaredDependency(name=n, pinned_version=index.entries[n].version, source="installed environment")
        for n in index.top_level()
    ]
