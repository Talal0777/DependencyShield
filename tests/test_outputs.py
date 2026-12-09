import json

from dependencyshield.cli import main
from dependencyshield.report import graph_svg, render_html, to_json
from dependencyshield.sample import SampleIndex, SampleOSV, sample_kev
from dependencyshield.web.app import create_app


def test_json_and_html_reports(sample_result):
    data = json.loads(to_json(sample_result))
    assert data["stats"]["vulnerable_packages"] == 4
    assert data["summaries"][0]["priority"] == "Critical"
    html = render_html(sample_result)
    assert "package-a" in html and "<style>" in html and "Hypothetical example" in html
    svg, trimmed = graph_svg(sample_result)
    assert svg.startswith("<svg") and not trimmed


def test_cli_sample_and_fail_on(tmp_path, capsys):
    out = tmp_path / "r.html"
    assert main(["sample", "--html", str(out)]) == 0
    assert out.exists()
    assert "package-a" in capsys.readouterr().out


def fake_scan(declared, sources, options, project_name="project", warnings=None, **_):
    from dependencyshield.scanner import scan
    index = SampleIndex()
    return scan(declared, sources, options, project_name=project_name, warnings=warnings,
                osv=SampleOSV(), kev=sample_kev(), index=index)


def test_web_flow():
    app = create_app(scan_function=fake_scan)
    client = app.test_client()
    assert b"Run scan" in client.get("/").data

    resp = client.post("/scan", data={"source": "paste", "requirements": "package-a==1.2.3\npackage-c==3.4.0",
                                      "project_name": "demo"})
    assert resp.status_code == 303
    page = client.get(resp.headers["Location"])
    assert b"package-a" in page.data and b"Critical" in page.data
    assert client.get(resp.headers["Location"] + "/report.json").json["stats"]["vulnerable_packages"] == 3

    assert client.post("/scan", data={"source": "paste"}).status_code == 400
    assert client.get("/results/does-not-exist").status_code == 404
    assert client.get("/sample").status_code == 302

    api = client.post("/api/scan", json={"requirements": "package-a==1.2.3"})
    assert api.status_code == 200 and api.json["summaries"][0]["name"] == "package-a"


def test_web_upload():
    import io
    app = create_app(scan_function=fake_scan)
    client = app.test_client()
    data = {"source": "upload", "files": [(io.BytesIO(b"package-e==5.1.0\n"), "requirements-dev.txt")]}
    resp = client.post("/scan", data=data, content_type="multipart/form-data")
    assert resp.status_code == 303
    page = client.get(resp.headers["Location"]).data.decode()
    assert "package-h" in page and "Dev" in page


def _large_scan(records):
    """A pasted-style project with version ranges: 3 declared packages pulling in 60 more."""
    from dependencyshield.graph import IndexEntry, PyPIIndex
    from dependencyshield.kev import KEVCatalog
    from dependencyshield.scanner import declared_from_text, scan

    class FakePyPI(PyPIIndex):
        def __init__(self):
            pass

        def get(self, name, specifier="", pinned=None):
            if name.startswith("top"):
                return IndexEntry("2.0.0", [f"lib{int(name[3:]) * 20 + i}" for i in range(20)])
            return IndexEntry("1.0.0", [])

    declared = declared_from_text("top0>=1\ntop1>=1\ntop2>=1\n", "requirements.txt", [])
    return scan(declared, ["requirements.txt"], osv=SampleOSV(records), kev=KEVCatalog(), index=FakePyPI())


def test_large_clean_project_shows_full_tree_and_every_package():
    result = _large_scan({})
    assert len(result.packages) == 63 and not result.summaries
    svg, trimmed = graph_svg(result)
    assert not trimmed and svg.count('<g class="node') == 64  # every package + the project
    html = render_html(result)
    assert "All scanned packages" in html and "lib59" in html
    assert any("version range" in w for w in result.warnings)


def test_large_vulnerable_project_trims_graph_but_offers_full_one():
    from dependencyshield.sample import _record

    record = _record("DEMO-X", "lib5", "Test advisory", "HIGH",
                     "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "0", "1.0.1", "CVE-0000-0009", "test")
    result = _large_scan({"lib5": [record]})
    svg, trimmed = graph_svg(result)
    assert trimmed and svg.count('<g class="node') == 3  # project -> top0 -> lib5
    html = render_html(result)
    assert "Show the full graph (63 packages)" in html and "All scanned packages" in html
