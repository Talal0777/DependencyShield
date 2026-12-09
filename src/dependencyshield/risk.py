"""Step 3 - Score: context-aware risk prioritisation.

Severity alone is not priority. The score combines five signals, each worth
a fixed number of points, so that every score can be explained line by line.

=====================  ===========================================  ======
Signal                 Rule                                         Points
=====================  ===========================================  ======
Severity               Critical / High / Medium / Low / Unknown     45/30/20/10/15
Dependency type        direct / transitive depth 2 / depth 3+       15/10/5
Usage                  production / development only                15/0
Known exploitation     CVE listed in CISA KEV                       25
Fix available          a fixed release exists                       5
=====================  ===========================================  ======

Score is capped at 100. Priority bands:
Critical >= 80, High >= 60, Medium >= 40, otherwise Low.

The weights are deliberately simple and live in one dictionary (``WEIGHTS``)
so they can be tuned and justified in the report.
"""

from __future__ import annotations

from .models import Finding, Priority, RiskFactor, Usage

WEIGHTS = {
    "severity": {"CRITICAL": 45, "HIGH": 30, "MEDIUM": 20, "LOW": 10, "UNKNOWN": 15},
    "direct": 15,
    "transitive_depth_2": 10,
    "transitive_deep": 5,
    "production": 15,
    "development": 0,
    "exploited": 25,
    "fix_available": 5,
}
BANDS = [(80, Priority.CRITICAL), (60, Priority.HIGH), (40, Priority.MEDIUM), (0, Priority.LOW)]


def priority_for(score: int) -> Priority:
    for threshold, priority in BANDS:
        if score >= threshold:
            return priority
    return Priority.LOW


def score_finding(finding: Finding) -> Finding:
    """Fill in score, priority and the list of factors for one finding."""
    vuln = finding.vulnerability
    factors: list[RiskFactor] = []

    sev = vuln.severity if vuln.severity in WEIGHTS["severity"] else "UNKNOWN"
    cvss = f" (CVSS {vuln.cvss_score:.1f})" if vuln.cvss_score is not None else ""
    factors.append(RiskFactor(
        f"Severity: {sev.title()}",
        WEIGHTS["severity"][sev],
        f"The advisory rates this {sev.lower()} severity{cvss}." if sev != "UNKNOWN"
        else "The advisory gives no severity rating, so it is treated as moderate.",
    ))

    if finding.direct:
        factors.append(RiskFactor("Direct dependency", WEIGHTS["direct"],
                                  "You declared this package yourself, so your code is likely to call it."))
    elif finding.depth <= 2:
        factors.append(RiskFactor("Transitive (depth 2)", WEIGHTS["transitive_depth_2"],
                                  "It is one step below a package you declared."))
    else:
        factors.append(RiskFactor(f"Transitive (depth {finding.depth})", WEIGHTS["transitive_deep"],
                                  "It is several steps below anything you declared, so exposure is less direct."))

    if finding.usage == Usage.PRODUCTION:
        factors.append(RiskFactor("Production use", WEIGHTS["production"],
                                  "It ships with the running application."))
    else:
        factors.append(RiskFactor("Development only", WEIGHTS["development"],
                                  "It is only used for development or testing, not in the deployed application."))

    if finding.exploited:
        factors.append(RiskFactor("Known exploited (CISA KEV)", WEIGHTS["exploited"],
                                  "CISA has confirmed this vulnerability is being exploited in the wild."))

    if vuln.fixed_version:
        factors.append(RiskFactor("Fix available", WEIGHTS["fix_available"],
                                  f"Version {vuln.fixed_version} fixes it, so it can be resolved now."))

    finding.factors = factors
    finding.score = min(100, sum(f.points for f in factors))
    finding.priority = priority_for(finding.score)
    return finding
