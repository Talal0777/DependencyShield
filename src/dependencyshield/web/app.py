"""Flask web dashboard.

Run with ``dependencyshield web`` (or ``python -m dependencyshield web``) and
open http://127.0.0.1:5000. The server binds to localhost only by default,
because the "Local folder" option reads files from this computer.
"""

from __future__ import annotations

import secrets
from collections import OrderedDict
from pathlib import Path

from flask import Flask, Response, abort, jsonify, redirect, request

from ..report import render_html, render_page, to_dict, to_json
from ..sample import run_sample_scan
from ..scanner import ScanError, ScanOptions, collect_declared, declared_from_text, scan
from ..parser import ParseError

MAX_RESULTS = 25


def create_app(scan_function=None, test_config: dict | None = None) -> Flask:
    """Application factory. ``scan_function`` can be swapped out in tests."""
    static = Path(__file__).parent / "static"
    app = Flask(__name__, static_folder=str(static), static_url_path="/static")
    app.config.update(SECRET_KEY=secrets.token_hex(16), MAX_CONTENT_LENGTH=2 * 1024 * 1024)
    if test_config:
        app.config.update(test_config)

    run_scan = scan_function or scan
    results: OrderedDict[str, object] = OrderedDict()

    def remember(result) -> str:
        scan_id = secrets.token_urlsafe(8)
        results[scan_id] = result
        while len(results) > MAX_RESULTS:
            results.popitem(last=False)
        return scan_id

    def get_result(scan_id):
        result = results.get(scan_id)
        if result is None:
            abort(404, "This scan is no longer in memory. Run it again.")
        return result

    def form_error(message: str, status: int = 400):
        return Response(render_page("index.html", error=message), status=status, mimetype="text/html")

    @app.get("/")
    def index():
        return render_page("index.html")

    @app.get("/sample")
    def sample():
        return redirect(f"/results/{remember(run_sample_scan())}")

    @app.post("/scan")
    def do_scan():
        form = request.form
        source = form.get("source", "upload")
        warnings: list[str] = []
        options = ScanOptions(offline=bool(form.get("offline")), include_dev=not form.get("prod_only"))
        declared, sources, name = [], [], form.get("project_name", "").strip() or "project"

        try:
            if source == "upload":
                files = [f for f in request.files.getlist("files") if f and f.filename]
                if not files:
                    return form_error("Choose at least one requirements*.txt or pyproject.toml file.")
                for upload in files:
                    filename = Path(upload.filename).name
                    text = upload.read().decode("utf-8", errors="replace")
                    declared += declared_from_text(text, filename, warnings)
                    sources.append(filename)
                name = "uploaded project"
            elif source == "paste":
                text = form.get("requirements", "")
                dev = form.get("requirements_dev", "")
                if not text.strip() and not dev.strip():
                    return form_error("Paste the contents of a requirements file first.")
                if text.strip():
                    declared += declared_from_text(text, "requirements.txt", warnings)
                    sources.append("requirements.txt (pasted)")
                if dev.strip():
                    declared += declared_from_text(dev, "requirements-dev.txt", warnings)
                    sources.append("requirements-dev.txt (pasted)")
            elif source == "folder":
                folder, venv = form.get("folder", "").strip(), form.get("venv", "").strip()
                if not folder and not venv:
                    return form_error("Enter a project folder, a virtual environment, or both.")
                if folder:
                    declared, sources = collect_declared([folder], warnings)
                    name = Path(folder).resolve().name
                if venv:
                    options.python, options.mode = venv, "environment"
                    if not folder:
                        name = Path(venv).resolve().parent.name
            else:
                return form_error("Unknown scan source.")

            declared = _merge(declared)
            result = run_scan(declared, sources, options, project_name=name, warnings=warnings)
        except (ScanError, ParseError, FileNotFoundError, RuntimeError) as exc:
            return form_error(str(exc))
        return redirect(f"/results/{remember(result)}", code=303)

    @app.get("/results/<scan_id>")
    def show(scan_id):
        return render_html(get_result(scan_id), standalone=False, scan_id=scan_id)

    @app.get("/results/<scan_id>/report.html")
    def download_html(scan_id):
        result = get_result(scan_id)
        return Response(render_html(result, standalone=True), mimetype="text/html",
                        headers={"Content-Disposition": f'attachment; filename="dependencyshield-{_slug(result.project_name)}.html"'})

    @app.get("/results/<scan_id>/report.json")
    def download_json(scan_id):
        result = get_result(scan_id)
        return Response(to_json(result), mimetype="application/json",
                        headers={"Content-Disposition": f'attachment; filename="dependencyshield-{_slug(result.project_name)}.json"'})

    @app.post("/api/scan")
    def api_scan():
        """JSON API: {"requirements": "...", "requirements_dev": "...", "project_name": "...", "offline": false}"""
        body = request.get_json(silent=True) or {}
        warnings: list[str] = []
        declared = []
        if body.get("requirements"):
            declared += declared_from_text(body["requirements"], "requirements.txt", warnings)
        if body.get("requirements_dev"):
            declared += declared_from_text(body["requirements_dev"], "requirements-dev.txt", warnings)
        if not declared:
            return jsonify(error="Send 'requirements' (and optionally 'requirements_dev') as text."), 400
        try:
            result = run_scan(_merge(declared), ["api"], ScanOptions(offline=bool(body.get("offline"))),
                              project_name=body.get("project_name") or "project", warnings=warnings)
        except ScanError as exc:
            return jsonify(error=str(exc)), 502
        return jsonify(to_dict(result))

    @app.errorhandler(413)
    def too_large(_):
        return form_error("That file is too large (limit 2 MB).", 413)

    return app


def _merge(declared):
    merged = {}
    for dep in declared:
        old = merged.get(dep.name)
        if old is None:
            merged[dep.name] = dep
        else:
            if dep.usage.value == "production":
                old.usage = dep.usage
            if dep.pinned_version and not old.pinned_version:
                old.pinned_version, old.specifier = dep.pinned_version, dep.specifier
    return list(merged.values())


def _slug(text: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "-" for c in text.lower()).strip("-") or "report"


def run(host: str = "127.0.0.1", port: int = 5000, debug: bool = False):
    app = create_app()
    print(f"DependencyShield dashboard running at http://{host}:{port}  (Ctrl+C to stop)")
    app.run(host=host, port=port, debug=debug)
