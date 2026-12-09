from dependencyshield.cache import JsonCache
from dependencyshield.graph import PyPIIndex, build_graph
from dependencyshield.kev import KEV_URL, KEVCatalog
from dependencyshield.models import DeclaredDependency

BASE = "https://pypi.org/pypi"


def release(requires_python=None, yanked=False):
    return [{"yanked": yanked, "requires_python": requires_python}]


def test_pypi_resolution_picks_newest_matching_release(tmp_path, fake_session):
    session = fake_session({
        ("GET", f"{BASE}/web-lib/1.0/json"): {"info": {"requires_dist": ["helper>=2,<3", "extra-only; extra == 'x'"]}},
        ("GET", f"{BASE}/helper/json"): {"info": {}, "releases": {
            "1.9": release(), "2.0": release(), "2.4": release(), "2.5": release(yanked=True),
            "2.6rc1": release(), "3.0": release(), "2.3": release(requires_python=">=4")}},
        ("GET", f"{BASE}/helper/2.4/json"): {"info": {"requires_dist": None}},
    })
    warnings = []
    index = PyPIIndex(session=session, cache=JsonCache(tmp_path), warnings=warnings)
    _, nodes = build_graph([DeclaredDependency("web-lib", "==1.0", "1.0")], index, warnings=warnings)
    assert nodes["helper"].version == "2.4"
    assert nodes["helper"].depth == 2
    assert "extra-only" not in nodes

    # Second run is answered from the cache (offline).
    offline = PyPIIndex(session=fake_session({}), cache=JsonCache(tmp_path), offline=True)
    _, again = build_graph([DeclaredDependency("web-lib", "==1.0", "1.0")], offline)
    assert again["helper"].version == "2.4"


def test_pypi_unknown_package_is_a_warning(fake_session):
    warnings = []
    index = PyPIIndex(session=fake_session({}), cache=None, warnings=warnings)
    _, nodes = build_graph([DeclaredDependency("nope", ">=1")], index, warnings=warnings)
    assert nodes["nope"].version is None
    assert any("nope" in w for w in warnings)


def test_kev_load_lookup_and_offline(tmp_path, fake_session):
    session = fake_session({("GET", KEV_URL): {"vulnerabilities": [{"cveID": "CVE-2021-0001", "dateAdded": "2021-11-03"}]}})
    cache = JsonCache(tmp_path)
    kev = KEVCatalog.load(session=session, cache=cache)
    assert kev.available and kev.lookup(["CVE-9999-1", "cve-2021-0001"])["dateAdded"] == "2021-11-03"
    assert KEVCatalog.load(cache=cache, offline=True).lookup(["CVE-2021-0001"])
    missing = KEVCatalog.load(cache=JsonCache(tmp_path / "empty"), offline=True)
    assert not missing.available and missing.error
