from dependencyshield.models import Usage
from dependencyshield.parser import (looks_like_dev, parse_files, parse_pyproject_text,
                                     parse_requirements_text)


def test_requirements_basic_lines():
    text = """
# comment
Flask==2.0.1
requests[socks] >= 2.25 ; python_version >= "3.6"   # inline comment
Jinja2===3.1.2 \\
    --hash=sha256:abc
--index-url https://example.org/simple
-e git+https://example.org/repo.git#egg=thing
numpy
"""
    warnings = []
    deps = {d.name: d for d in parse_requirements_text(text, warnings=warnings)}
    assert set(deps) == {"flask", "requests", "jinja2", "numpy"}
    assert deps["flask"].pinned_version == "2.0.1"
    assert deps["jinja2"].pinned_version == "3.1.2"
    assert deps["requests"].pinned_version is None
    assert deps["requests"].extras == ["socks"]
    assert deps["numpy"].specifier == ""
    assert any("editable" in w for w in warnings)


def test_bad_line_is_a_warning_not_a_crash():
    warnings = []
    deps = parse_requirements_text("good==1.0\nthis is not valid ===\n", warnings=warnings)
    assert [d.name for d in deps] == ["good"]
    assert warnings


def test_dev_file_names():
    assert looks_like_dev("requirements-dev.txt")
    assert looks_like_dev("requirements_test.txt")
    assert looks_like_dev("docs")
    assert not looks_like_dev("requirements.txt")
    assert not looks_like_dev("requirements-prod.txt")
    assert not looks_like_dev("devices.txt")


def test_include_and_merge(tmp_path):
    (tmp_path / "requirements.txt").write_text("flask==2.0.1\n")
    (tmp_path / "requirements-dev.txt").write_text("-r requirements.txt\npytest==7.0\n")
    deps = {d.name: d for d in parse_files([tmp_path / "requirements.txt", tmp_path / "requirements-dev.txt"])}
    assert deps["flask"].usage == Usage.PRODUCTION
    assert deps["pytest"].usage == Usage.DEVELOPMENT


def test_pyproject_pep621_groups_and_poetry():
    text = """
[project]
dependencies = ["flask==2.0.1", "requests>=2"]
[project.optional-dependencies]
test = ["pytest==7.0.0"]
server = ["gunicorn"]
[dependency-groups]
lint = ["ruff"]
[tool.poetry.dependencies]
python = "^3.11"
rich = "13.7.0"
[tool.poetry.group.dev.dependencies]
black = "^24.0"
"""
    deps = {d.name: d for d in parse_pyproject_text(text)}
    assert deps["flask"].pinned_version == "2.0.1"
    assert deps["pytest"].usage == Usage.DEVELOPMENT
    assert deps["gunicorn"].usage == Usage.PRODUCTION
    assert deps["ruff"].usage == Usage.DEVELOPMENT
    assert deps["rich"].pinned_version == "13.7.0"
    assert deps["black"].usage == Usage.DEVELOPMENT
    assert "python" not in deps


def test_url_requirement_is_not_looked_up_on_pypi():
    """A private 'name @ URL' package must never be matched to a public PyPI project."""
    from dependencyshield.graph import PyPIIndex, build_graph

    warnings: list[str] = []
    deps = parse_requirements_text("mypkg @ https://example.com/mypkg-1.0.tar.gz\n", warnings=warnings)
    assert deps[0].direct_url == "https://example.com/mypkg-1.0.tar.gz"

    class NoNetworkPyPI(PyPIIndex):
        def get(self, *args, **kwargs):
            raise AssertionError("PyPI must not be queried for URL requirements")

    graph_warnings: list[str] = []
    build_graph(deps, NoNetworkPyPI(), warnings=graph_warnings)
    assert any("not looked up on PyPI" in w for w in graph_warnings)
