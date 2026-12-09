"""Step 5 - Show: JSON export, dependency-graph drawing and HTML rendering.

The same ``render_html`` function produces both the web dashboard page and
the standalone HTML report (CSS inlined, works offline, can be emailed or
printed to PDF from the browser).
"""

from __future__ import annotations

import json
from dataclasses import asdict
from html import escape
from importlib import resources

import networkx as nx
from jinja2 import Environment, PackageLoader, select_autoescape

from .models import Priority, ScanResult
from .risk import BANDS, WEIGHTS

PRIORITY_COLORS = {
    "Critical": "#f43f5e",
    "High": "#fb923c",
    "Medium": "#facc15",
    "Low": "#94a3b8",
}


# --------------------------------------------------------------------------- #
# JSON
# --------------------------------------------------------------------------- #

def to_dict(result: ScanResult) -> dict:
    data = asdict(result)
    data["stats"] = result.stats
    data["tool"] = {"name": "DependencyShield", "version": _version()}
    return data


def to_json(result: ScanResult, indent: int = 2) -> str:
    return json.dumps(to_dict(result), indent=indent, default=str)


def _version() -> str:
    from . import __version__

    return __version__


# --------------------------------------------------------------------------- #
# Dependency graph (SVG, layered left to right by depth)
# --------------------------------------------------------------------------- #

def graph_svg(result: ScanResult, max_nodes: int = 45, trim: bool = True) -> tuple[str, bool]:
    """Return (svg markup, trimmed) for the dependency graph.

    Small projects show every package. Large ones with vulnerabilities show
    only the packages on a path to something vulnerable, so the picture stays
    readable; the full graph is still available with ``trim=False``. A large
    project with nothing vulnerable always gets the full graph.
    """
    graph = nx.DiGraph()
    root = result.project_name
    graph.add_node(root)
    graph.add_edges_from(result.edges)

    vulnerable = {s.name: s for s in result.summaries}
    trimmed = False
    if trim and vulnerable and graph.number_of_nodes() > max_nodes:
        keep = {root}
        for name in vulnerable:
            if name in graph:
                keep |= {name} | (nx.ancestors(graph, name))
        graph = graph.subgraph(keep).copy()
        trimmed = True

    depth = nx.single_source_shortest_path_length(graph, root) if root in graph else {}
    layers: dict[int, list[str]] = {}
    for node, d in depth.items():
        layers.setdefault(d, []).append(node)
    for d in layers:
        layers[d].sort(key=lambda n: (n not in vulnerable, n))

    box_w, box_h, col_gap, row_gap, pad = 170, 40, 70, 16, 20
    positions = {}
    for d, names in layers.items():
        for i, name in enumerate(names):
            positions[name] = (pad + d * (box_w + col_gap), pad + i * (box_h + row_gap))
    if not positions:
        return "", trimmed
    width = int(pad * 2 + (max(layers) + 1) * box_w + max(layers) * col_gap + col_gap * 0.6)
    height = pad * 2 + max(len(v) for v in layers.values()) * (box_h + row_gap) - row_gap

    versions = {p.name: p.version for p in result.packages}
    parts = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {width} {height}" '
             f'width="{width}" height="{height}" role="img" aria-label="Dependency graph" class="dep-graph">']

    for a, b in graph.edges:
        if a not in positions or b not in positions:
            continue
        x1, y1 = positions[a][0] + box_w, positions[a][1] + box_h / 2
        x2, y2 = positions[b][0], positions[b][1] + box_h / 2
        if positions[a][0] == positions[b][0]:  # same column: loop around the right-hand side
            x = positions[a][0] + box_w
            bend = x + col_gap * 0.6
            d_attr = f"M{x},{y1} C{bend},{y1} {bend},{y2} {x},{y2}"
        elif x2 <= x1:  # edge back to an earlier column
            x1, x2 = positions[a][0] + box_w / 2, positions[b][0] + box_w / 2
            y1, y2 = positions[a][1] + box_h, positions[b][1]
            d_attr = f"M{x1},{y1} C{x1},{y1 + 30} {x2},{y2 - 30} {x2},{y2}"
        else:
            mid = (x1 + x2) / 2
            d_attr = f"M{x1},{y1} C{mid},{y1} {mid},{y2} {x2},{y2}"
        hot = b in vulnerable
        parts.append(f'<path d="{d_attr}" class="edge{" edge-hot" if hot else ""}"/>')

    for name, (x, y) in positions.items():
        summary = vulnerable.get(name)
        cls = "node"
        if name == root:
            cls += " node-root"
        elif summary:
            cls += f" node-vuln prio-{summary.priority.value.lower()}"
        label = escape(name if len(name) <= 20 else name[:19] + "…")
        ver = versions.get(name)
        sub = "your project" if name == root else (escape(ver) if ver else "version unknown")
        target = f' data-target="{escape(name)}"' if summary else ""
        parts.append(
            f'<g class="{cls}"{target} transform="translate({x},{y})"><title>{escape(name)}</title>'
            f'<rect width="{box_w}" height="{box_h}" rx="8"/>'
            f'<text x="12" y="17" class="n-name">{label}</text>'
            f'<text x="12" y="31" class="n-ver">{sub}</text></g>'
        )
    parts.append("</svg>")
    return "".join(parts), trimmed


# --------------------------------------------------------------------------- #
# HTML
# --------------------------------------------------------------------------- #

_env = Environment(
    loader=PackageLoader("dependencyshield", "web/templates"),
    autoescape=select_autoescape(["html"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


def _static(name: str) -> str:
    return resources.files("dependencyshield").joinpath("web", "static", name).read_text(encoding="utf-8")


def scoring_table() -> list[tuple[str, str]]:
    sev = WEIGHTS["severity"]
    return [
        ("Severity", f"Critical {sev['CRITICAL']} · High {sev['HIGH']} · Medium {sev['MEDIUM']} · Low {sev['LOW']} · Unknown {sev['UNKNOWN']}"),
        ("Dependency type", f"Direct {WEIGHTS['direct']} · Transitive depth 2: {WEIGHTS['transitive_depth_2']} · Deeper: {WEIGHTS['transitive_deep']}"),
        ("Usage", f"Production {WEIGHTS['production']} · Development only {WEIGHTS['development']}"),
        ("Known exploited (CISA KEV)", f"+{WEIGHTS['exploited']}"),
        ("Fix available", f"+{WEIGHTS['fix_available']}"),
        ("Priority bands", " · ".join(f"{p.value} ≥ {t}" for t, p in BANDS if t) + " · otherwise Low"),
    ]


def render_html(result: ScanResult, standalone: bool = True, scan_id: str | None = None) -> str:
    svg, trimmed = graph_svg(result)
    full_svg = graph_svg(result, trim=False)[0] if trimmed else ""
    template = _env.get_template("results.html")
    return template.render(
        r=result,
        stats=result.stats,
        svg=svg,
        graph_trimmed=trimmed,
        full_svg=full_svg,
        standalone=standalone,
        scan_id=scan_id,
        css=_static("style.css") if standalone else None,
        js=_static("app.js"),
        colors=PRIORITY_COLORS,
        scoring=scoring_table(),
        Priority=Priority,
        version=_version(),
    )


def render_page(template: str, **context) -> str:
    """Render another dashboard page (e.g. the scan form) with the shared layout."""
    context.setdefault("standalone", False)
    context.setdefault("version", _version())
    return _env.get_template(template).render(**context)
