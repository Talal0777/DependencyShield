from dependencyshield.cache import JsonCache
from dependencyshield.cvss import base_score, severity_from_score
from dependencyshield.osv import OSVClient, deduplicate, fixed_version_for, severity_of, to_vulnerability
from dependencyshield.sample import SAMPLE_RECORDS


def test_cvss_reference_scores():
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert base_score("CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:N") == 0.0
    assert base_score("CVSS:4.0/AV:N") is None
    assert severity_from_score(9.8) == "CRITICAL" and severity_from_score(5.0) == "MEDIUM"


def _record(events, name="pkg"):
    return {"id": "X-1", "affected": [{"package": {"ecosystem": "PyPI", "name": name},
                                       "ranges": [{"type": "ECOSYSTEM", "events": events}]}]}


def test_fixed_version_picks_the_matching_range():
    record = _record([{"introduced": "0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"fixed": "2.3.1"}])
    assert fixed_version_for(record, "pkg", "1.2") == "1.5"
    assert fixed_version_for(record, "pkg", "2.1") == "2.3.1"
    assert fixed_version_for(record, "pkg", "1.7") is None
    assert fixed_version_for(record, "Other", "1.2") is None


def test_severity_label_and_fallback_to_cvss():
    rec = {"database_specific": {"severity": "MODERATE"}}
    assert severity_of(rec)[0] == "MEDIUM"
    rec = {"severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}]}
    assert severity_of(rec)[:2] == ("CRITICAL", 9.8)
    assert severity_of({})[0] == "UNKNOWN"


def test_deduplicate_pysec_and_ghsa():
    a = to_vulnerability({"id": "PYSEC-1", "aliases": ["CVE-1", "GHSA-x"], "affected": []}, "p", "1")
    b = to_vulnerability({"id": "GHSA-x", "aliases": ["CVE-1"], "database_specific": {"severity": "HIGH"},
                          "affected": []}, "p", "1")
    c = to_vulnerability({"id": "GHSA-y", "aliases": [], "affected": []}, "p", "1")
    out = deduplicate([a, b, c])
    assert [v.id for v in out] == ["GHSA-x", "GHSA-y"]
    assert "PYSEC-1" in out[0].aliases


def test_client_batches_paginates_and_caches(tmp_path, fake_session):
    pages = {"n": 0}

    def querybatch(body):
        pages["n"] += 1
        if pages["n"] == 1:
            return {"results": [{"vulns": [{"id": "DEMO-2026-0001", "modified": "m"}], "next_page_token": "t"}, {}]}
        assert body["queries"][0]["page_token"] == "t"
        return {"results": [{"vulns": []}]}

    record = SAMPLE_RECORDS["package-a"][0]
    session = fake_session({
        ("POST", "https://api.osv.dev/v1/querybatch"): querybatch,
        ("GET", "https://api.osv.dev/v1/vulns/DEMO-2026-0001"): record,
    })
    cache = JsonCache(tmp_path)
    client = OSVClient(session=session, cache=cache)
    found = client.vulnerabilities_for([("package-a", "1.2.3"), ("clean", "1.0")])
    assert [v.id for v in found[("package-a", "1.2.3")]] == ["DEMO-2026-0001"]
    assert found[("package-a", "1.2.3")][0].fixed_version == "1.2.5"
    assert found[("clean", "1.0")] == []

    # Offline mode now works from the cache without any network call.
    offline = OSVClient(session=fake_session({}), cache=cache, offline=True)
    again = offline.vulnerabilities_for([("package-a", "1.2.3")])
    assert again[("package-a", "1.2.3")][0].id == "DEMO-2026-0001"
