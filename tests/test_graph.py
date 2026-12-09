from dependencyshield.graph import EnvironmentIndex, IndexEntry, build_graph
from dependencyshield.models import DeclaredDependency, Usage
from dependencyshield.sample import SampleIndex


def test_depth_paths_and_usage():
    declared = [
        DeclaredDependency("app-lib", "==1.0", "1.0", Usage.PRODUCTION),
        DeclaredDependency("test-tool", "==2.0", "2.0", Usage.DEVELOPMENT),
    ]
    index = SampleIndex({
        "app-lib": IndexEntry("1.0", ["shared", "optional-thing; extra == 'fast'"]),
        "test-tool": IndexEntry("2.0", ["shared", "dev-only"]),
        "shared": IndexEntry("3.0", ["leaf"]),
        "dev-only": IndexEntry("1.1", []),
        "leaf": IndexEntry("0.1", []),
        "optional-thing": IndexEntry("9.9", []),
    })
    warnings = []
    graph, nodes = build_graph(declared, index, warnings=warnings)
    assert nodes["app-lib"].direct and nodes["app-lib"].depth == 1
    assert nodes["leaf"].depth == 3
    assert nodes["leaf"].paths[0] == ["app-lib", "shared", "leaf"] or nodes["leaf"].paths[0][0] == "test-tool"
    # shared is reachable from a production dependency, so it counts as production
    assert nodes["shared"].usage == Usage.PRODUCTION
    assert nodes["dev-only"].usage == Usage.DEVELOPMENT
    # extras that nobody asked for are not followed
    assert "optional-thing" not in nodes


def test_requested_extra_is_followed():
    declared = [DeclaredDependency("app-lib", "", None, Usage.PRODUCTION, extras=["fast"])]
    index = SampleIndex({
        "app-lib": IndexEntry("1.0", ["optional-thing; extra == 'fast'"]),
        "optional-thing": IndexEntry("9.9", []),
    })
    _, nodes = build_graph(declared, index)
    assert nodes["optional-thing"].depth == 2


def test_environment_index_reads_current_interpreter():
    index = EnvironmentIndex()  # the Python running the tests
    assert "pytest" in index.entries
    assert index.entries["pytest"].version
    assert "python_version" in index.environment


def test_environment_dump_and_missing_requirement():
    dump = {"packages": {"Top": {"version": "1.0", "requires": ["Absent>=1", "Present"]},
                         "Present": {"version": "2.0", "requires": []}}, "env": None}
    index = EnvironmentIndex(dump=dump)
    warnings = []
    _, nodes = build_graph([DeclaredDependency("top", "==1.0", "1.0")], index, warnings=warnings)
    assert set(nodes) == {"top", "present"}
    assert any("absent" in w for w in warnings)
