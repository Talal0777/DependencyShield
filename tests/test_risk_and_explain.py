from dependencyshield.models import Finding, Priority, Usage, Vulnerability
from dependencyshield.risk import priority_for, score_finding


def make(severity="HIGH", direct=True, depth=1, usage=Usage.PRODUCTION, exploited=False, fix="1.1"):
    vuln = Vulnerability(id="X", summary="s", severity=severity, fixed_version=fix)
    return score_finding(Finding("p", "1.0", vuln, direct, usage, depth, [["p"]], exploited=exploited))


def test_bands():
    assert priority_for(80) == Priority.CRITICAL
    assert priority_for(79) == Priority.HIGH
    assert priority_for(40) == Priority.MEDIUM
    assert priority_for(39) == Priority.LOW


def test_context_changes_priority_not_just_severity():
    prod_direct = make("HIGH")
    dev_deep = make("HIGH", direct=False, depth=4, usage=Usage.DEVELOPMENT)
    assert prod_direct.priority == Priority.HIGH
    assert dev_deep.priority == Priority.MEDIUM  # same advisory, lower project priority
    assert make("MEDIUM", direct=False, depth=3, usage=Usage.DEVELOPMENT, fix=None).priority == Priority.LOW
    # a medium issue that is being exploited outranks an unexploited high one
    assert make("MEDIUM", exploited=True).score > make("HIGH").score


def test_score_is_sum_of_factors_and_capped():
    f = make("CRITICAL", exploited=True)
    assert f.score == 100 and sum(x.points for x in f.factors) >= 100
    g = make("LOW", fix=None)
    assert g.score == sum(x.points for x in g.factors)
    assert not any(x.label == "Fix available" for x in g.factors)


def test_sample_scan_explanations(sample_result):
    top = sample_result.summaries[0]
    assert top.name == "package-a" and top.priority == Priority.CRITICAL and top.exploited
    assert "1.2.5" in top.recommendation
    transitive = next(s for s in sample_result.summaries if s.name == "package-b")
    assert not transitive.direct
    assert "package-a" in transitive.recommendation
    assert any("package-a → package-b" in r for r in transitive.findings[0].reasons)
    c = next(s for s in sample_result.summaries if s.name == "package-c")
    assert len(c.findings) == 2 and "no fixed release" in c.recommendation
    h = next(s for s in sample_result.summaries if s.name == "package-h")
    assert h.usage == Usage.DEVELOPMENT


def test_sorted_by_priority_then_score(sample_result):
    keys = [(-s.priority.rank, -s.score) for s in sample_result.summaries]
    assert keys == sorted(keys)
