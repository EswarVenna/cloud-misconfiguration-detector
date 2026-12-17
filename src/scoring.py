"""Risk scoring for the Cloud Misconfiguration Detector.

Two scores are produced:

* **Per-finding risk score (0-100)** -- a fixed base value per severity,
  so findings can be ranked and triaged consistently:
  Critical 95, High 75, Medium 50, Low 25.

* **Overall posture score (0-100, higher is better)** -- starts at 100
  for a clean configuration and decays as findings accumulate:

      posture = round(100 * exp(-total_weight / 60))

  where each finding contributes a weight by severity
  (Critical 20, High 12, Medium 6, Low 3). The exponential decay means
  the first few serious findings hurt the most -- which matches how a
  real posture score behaves -- while a long tail of medium findings
  still drags the score down without instantly pinning it to zero.

  Examples: 0 findings -> 100. One Critical -> ~72. The bundled sample
  config (13 findings) -> 9. A clean config -> 100.
"""

from __future__ import annotations

import math
from collections import Counter

from checks import Finding, SEVERITIES

RISK_SCORE_BY_SEVERITY = {
    "Critical": 95,
    "High": 75,
    "Medium": 50,
    "Low": 25,
}

POSTURE_WEIGHT_BY_SEVERITY = {
    "Critical": 20,
    "High": 12,
    "Medium": 6,
    "Low": 3,
}

# Controls how fast the posture score decays as findings pile up.
_DECAY_CONSTANT = 60.0


def risk_score(finding: Finding) -> int:
    """Per-finding risk score in the range 0-100."""
    return RISK_SCORE_BY_SEVERITY.get(finding.severity, 25)


def posture_score(findings: list[Finding]) -> int:
    """Overall posture score in the range 0-100 (100 = clean)."""
    total_weight = sum(
        POSTURE_WEIGHT_BY_SEVERITY.get(f.severity, 3) for f in findings
    )
    return round(100 * math.exp(-total_weight / _DECAY_CONSTANT))


def posture_grade(score: int) -> str:
    """Letter-style label for a posture score, for display purposes."""
    if score >= 90:
        return "Excellent"
    if score >= 75:
        return "Good"
    if score >= 50:
        return "Fair"
    if score >= 25:
        return "Poor"
    return "Critical"


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    """Finding count per severity, with every severity present."""
    counts = Counter(f.severity for f in findings)
    return {severity: counts.get(severity, 0) for severity in SEVERITIES}
