"""Step 1 - Read: parse the project's dependency files.

Supported inputs
----------------
* ``requirements*.txt`` (pip format, including ``-r other.txt`` includes,
  comments, environment markers, ``--hash`` options and line continuations)
* ``pyproject.toml`` (PEP 621 ``[project]`` tables, PEP 735
  ``[dependency-groups]`` and Poetry's ``[tool.poetry]`` tables)

Production vs development
-------------------------
A dependency counts as *development* when it comes from a file or group whose
name looks like a development one (``requirements-dev.txt``, ``[test]``,
``dev-dependencies`` ...). Everything else counts as *production*.
"""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

from .models import DeclaredDependency, Usage

DEV_WORDS = ("dev", "test", "tests", "testing", "lint", "docs", "doc", "ci", "typing", "qa")
_DEV_PATTERN = re.compile(r"(^|[-_.\s/\\])(" + "|".join(DEV_WORDS) + r")($|[-_.\s/\\])", re.I)


class ParseError(Exception):
    """Raised when a dependency file cannot be read at all."""


def looks_like_dev(name: str) -> bool:
    """True if a file or group name suggests development-only use."""
    stem = Path(name).name.lower().removesuffix(".txt").removesuffix(".in")
    return bool(_DEV_PATTERN.search(stem)) or stem in DEV_WORDS


def _pinned(req: Requirement) -> str | None:
    """Return the exact version if the requirement is pinned with == or ===."""
    specs = list(req.specifier)
    if len(specs) == 1 and specs[0].operator in ("==", "===") and "*" not in specs[0].version:
        return specs[0].version
    return None


def _logical_lines(text: str):
    """Yield (line_number, line) with backslash continuations joined."""
    buffer, start = "", None
    for number, raw in enumerate(text.splitlines(), start=1):
        if start is None:
            start = number
        line = raw.rstrip()
        if line.endswith("\\"):
            buffer += line[:-1] + " "
            continue
        buffer += line
        yield start, buffer
        buffer, start = "", None
    if buffer:
        yield start, buffer


def parse_requirements_text(
    text: str,
    source: str = "requirements.txt",
    usage: Usage | None = None,
    base_dir: Path | None = None,
    warnings: list[str] | None = None,
    _seen: set[Path] | None = None,
) -> list[DeclaredDependency]:
    """Parse the contents of a pip requirements file."""
    warnings = warnings if warnings is not None else []
    usage = usage or (Usage.DEVELOPMENT if looks_like_dev(source) else Usage.PRODUCTION)
    _seen = _seen if _seen is not None else set()
    deps: list[DeclaredDependency] = []

    for number, line in _logical_lines(text):
        # Strip comments (a '#' preceded by whitespace or at line start).
        line = re.split(r"(^|\s)#", line, maxsplit=1)[0].strip()
        if not line:
            continue

        # Nested requirement files: -r other.txt / --requirement other.txt
        include = re.match(r"^(-r|--requirement)[\s=]+(\S+)", line)
        if include:
            if base_dir is None:
                warnings.append(f"{source}:{number}: cannot follow '{line}' (no base folder)")
                continue
            target = (base_dir / include.group(2)).resolve()
            if target in _seen:
                continue
            _seen.add(target)
            if not target.exists():
                warnings.append(f"{source}:{number}: included file not found: {include.group(2)}")
                continue
            nested_usage = Usage.DEVELOPMENT if looks_like_dev(target.name) else usage
            deps += parse_requirements_text(
                target.read_text(encoding="utf-8", errors="replace"),
                source=target.name,
                usage=nested_usage,
                base_dir=target.parent,
                warnings=warnings,
                _seen=_seen,
            )
            continue

        # Editable installs, constraints and global options are not packages we can look up.
        if line.startswith(("-e", "--editable", "-c", "--constraint")):
            warnings.append(f"{source}:{number}: skipped '{line}' (editable/constraint entry)")
            continue
        if line.startswith("-"):
            continue  # --index-url, --extra-index-url, --find-links, etc.

        # Per-requirement options such as --hash come after the requirement.
        line = re.split(r"\s+--?[A-Za-z]", line, maxsplit=1)[0].strip()

        try:
            req = Requirement(line)
        except InvalidRequirement:
            warnings.append(f"{source}:{number}: could not understand '{line}'")
            continue
        if req.url:
            warnings.append(f"{source}:{number}: '{req.name}' is installed from a URL; version unknown")

        deps.append(
            DeclaredDependency(
                name=canonicalize_name(req.name),
                specifier=str(req.specifier),
                pinned_version=_pinned(req),
                usage=usage,
                source=source,
                line=number,
                extras=sorted(req.extras),
                direct_url=req.url or None,
            )
        )
    return deps


def parse_requirements_file(path: str | Path, warnings: list[str] | None = None) -> list[DeclaredDependency]:
    path = Path(path)
    if not path.exists():
        raise ParseError(f"File not found: {path}")
    return parse_requirements_text(
        path.read_text(encoding="utf-8", errors="replace"),
        source=path.name,
        base_dir=path.parent,
        warnings=warnings,
        _seen={path.resolve()},
    )


def _from_strings(items, source, usage, warnings) -> list[DeclaredDependency]:
    deps = []
    for item in items or []:
        try:
            req = Requirement(item)
        except InvalidRequirement:
            warnings.append(f"{source}: could not understand '{item}'")
            continue
        deps.append(
            DeclaredDependency(
                name=canonicalize_name(req.name),
                specifier=str(req.specifier),
                pinned_version=_pinned(req),
                usage=usage,
                source=source,
                extras=sorted(req.extras),
                direct_url=req.url or None,
            )
        )
    return deps


def _poetry_spec(value) -> tuple[str, str | None]:
    """Turn a Poetry constraint ('^1.2', '1.2.3', {version=...}) into (specifier, pinned)."""
    if isinstance(value, dict):
        value = value.get("version", "")
    value = str(value or "").strip()
    if re.fullmatch(r"\d+(\.\d+)*", value):
        return f"=={value}", value
    if value.startswith("=="):
        return value, value[2:]
    return value, None


def parse_pyproject_text(text: str, source: str = "pyproject.toml", warnings: list[str] | None = None):
    """Parse a pyproject.toml file's dependency tables."""
    warnings = warnings if warnings is not None else []
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ParseError(f"{source}: invalid TOML ({exc})") from exc

    deps: list[DeclaredDependency] = []
    project = data.get("project", {})
    deps += _from_strings(project.get("dependencies"), source, Usage.PRODUCTION, warnings)
    for group, items in project.get("optional-dependencies", {}).items():
        usage = Usage.DEVELOPMENT if looks_like_dev(group) else Usage.PRODUCTION
        deps += _from_strings(items, f"{source} [{group}]", usage, warnings)

    # PEP 735 dependency groups are development tooling by definition.
    for group, items in data.get("dependency-groups", {}).items():
        strings = [i for i in items if isinstance(i, str)]
        deps += _from_strings(strings, f"{source} [{group}]", Usage.DEVELOPMENT, warnings)

    # Poetry
    poetry = data.get("tool", {}).get("poetry", {})
    sections = [("dependencies", Usage.PRODUCTION), ("dev-dependencies", Usage.DEVELOPMENT)]
    for key, usage in sections:
        for name, value in poetry.get(key, {}).items():
            if name.lower() == "python":
                continue
            spec, pinned = _poetry_spec(value)
            deps.append(DeclaredDependency(canonicalize_name(name), spec, pinned, usage, f"{source} [poetry]"))
    for group, body in poetry.get("group", {}).items():
        usage = Usage.DEVELOPMENT if looks_like_dev(group) else Usage.PRODUCTION
        for name, value in body.get("dependencies", {}).items():
            spec, pinned = _poetry_spec(value)
            deps.append(DeclaredDependency(canonicalize_name(name), spec, pinned, usage, f"{source} [poetry.{group}]"))
    return deps


def parse_pyproject_file(path: str | Path, warnings: list[str] | None = None):
    path = Path(path)
    if not path.exists():
        raise ParseError(f"File not found: {path}")
    return parse_pyproject_text(path.read_text(encoding="utf-8"), source=path.name, warnings=warnings)


def discover_dependency_files(folder: str | Path) -> list[Path]:
    """Find dependency files in the top level of a project folder."""
    folder = Path(folder)
    if not folder.is_dir():
        raise ParseError(f"Not a folder: {folder}")
    found = sorted(folder.glob("requirements*.txt")) + sorted((folder / "requirements").glob("*.txt"))
    if (folder / "pyproject.toml").exists():
        found.append(folder / "pyproject.toml")
    return found


def parse_files(paths, warnings: list[str] | None = None) -> list[DeclaredDependency]:
    """Parse several dependency files and merge the results.

    If the same package is declared more than once, production wins over
    development and a pinned declaration wins over an unpinned one.
    """
    warnings = warnings if warnings is not None else []
    merged: dict[str, DeclaredDependency] = {}
    for path in paths:
        path = Path(path)
        if path.name == "pyproject.toml":
            items = parse_pyproject_file(path, warnings)
        else:
            items = parse_requirements_file(path, warnings)
        for dep in items:
            old = merged.get(dep.name)
            if old is None:
                merged[dep.name] = dep
                continue
            if dep.usage == Usage.PRODUCTION:
                old.usage = Usage.PRODUCTION
            old.extras = sorted(set(old.extras) | set(dep.extras))
            if dep.pinned_version and not old.pinned_version:
                old.pinned_version, old.specifier = dep.pinned_version, dep.specifier
    return list(merged.values())
