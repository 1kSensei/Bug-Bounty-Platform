"""CVSS v3.1 Base Score calculator.

Implements the official Base metric equations from the FIRST.org CVSS
v3.1 specification (section 7.4) exactly — vector string parsing,
Impact/Exploitability sub-scores, and the scope-dependent combination
formula, including the specification's own round-up function (which
uses integer arithmetic to avoid ordinary floating-point rounding
giving a different answer than the spec intends on the 0.05 boundary
cases).

Reference vector for a sanity check: `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`
is the canonical "unauthenticated RCE" vector and scores 9.8 (Critical)
under the official calculator — `tests/test_cvss.py` checks this
exactly.
"""
from __future__ import annotations

import math
import re
from dataclasses import dataclass
from typing import Dict


class CVSSError(ValueError):
    """Raised for a malformed or incomplete CVSS vector string."""


# metric -> {value: weight}
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.20}
_AC = {"L": 0.77, "H": 0.44}
_PR_UNCHANGED = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.50}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.00}

_REQUIRED_METRICS = ("AV", "AC", "PR", "UI", "S", "C", "I", "A")

_METRIC_LABELS = {
    "AV": {"N": "Network", "A": "Adjacent", "L": "Local", "P": "Physical"},
    "AC": {"L": "Low", "H": "High"},
    "PR": {"N": "None", "L": "Low", "H": "High"},
    "UI": {"N": "None", "R": "Required"},
    "S": {"U": "Unchanged", "C": "Changed"},
    "C": {"H": "High", "L": "Low", "N": "None"},
    "I": {"H": "High", "L": "Low", "N": "None"},
    "A": {"H": "High", "L": "Low", "N": "None"},
}


@dataclass(frozen=True)
class CVSSResult:
    vector: str
    base_score: float
    severity: str
    impact_subscore: float
    exploitability_subscore: float
    metrics: Dict[str, str]

    def summary(self) -> str:
        return f"{self.base_score} {self.severity} ({self.vector})"


def parse_vector(vector: str) -> Dict[str, str]:
    """Parse a `CVSS:3.1/AV:N/AC:L/...` string into a metric dict."""
    vector = vector.strip()
    prefix = "CVSS:3.1/"
    if not vector.startswith(prefix):
        raise CVSSError(f"vector must start with '{prefix}'")

    metrics: Dict[str, str] = {}
    for segment in vector[len(prefix):].split("/"):
        if not segment:
            continue
        if ":" not in segment:
            raise CVSSError(f"malformed metric segment: {segment!r}")
        key, value = segment.split(":", 1)
        metrics[key] = value

    missing = [m for m in _REQUIRED_METRICS if m not in metrics]
    if missing:
        raise CVSSError(f"missing required base metrics: {', '.join(missing)}")

    for key in _REQUIRED_METRICS:
        valid_values = _METRIC_LABELS[key]
        if metrics[key] not in valid_values:
            raise CVSSError(
                f"invalid value {metrics[key]!r} for metric {key}; "
                f"expected one of {sorted(valid_values)}"
            )

    return metrics


def _roundup(value: float) -> float:
    """CVSS spec's own round-up-to-1-decimal, done in integer space.

    Ordinary `round(value, 1)` uses banker's rounding and floating
    point representation, which can disagree with the spec at exact
    boundary values (e.g. 4.0 vs 4.05 cases) — the spec defines this
    exact integer-scaled procedure specifically to avoid that.
    """
    int_value = int(round(value * 100000))
    if int_value % 10000 == 0:
        return int_value / 100000.0
    return (math.floor(int_value / 10000) + 1) / 10.0


def severity_rating(score: float) -> str:
    if score <= 0.0:
        return "None"
    if score < 4.0:
        return "Low"
    if score < 7.0:
        return "Medium"
    if score < 9.0:
        return "High"
    return "Critical"


def score_vector(vector: str) -> CVSSResult:
    metrics = parse_vector(vector)
    scope_changed = metrics["S"] == "C"

    av = _AV[metrics["AV"]]
    ac = _AC[metrics["AC"]]
    pr = (_PR_CHANGED if scope_changed else _PR_UNCHANGED)[metrics["PR"]]
    ui = _UI[metrics["UI"]]
    c, i, a = _CIA[metrics["C"]], _CIA[metrics["I"]], _CIA[metrics["A"]]

    iss = 1 - ((1 - c) * (1 - i) * (1 - a))

    if scope_changed:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss

    exploitability = 8.22 * av * ac * pr * ui

    if impact <= 0:
        base_score = 0.0
    elif scope_changed:
        base_score = _roundup(min(1.08 * (impact + exploitability), 10.0))
    else:
        base_score = _roundup(min(impact + exploitability, 10.0))

    return CVSSResult(
        vector=f"CVSS:3.1/{'/'.join(f'{k}:{metrics[k]}' for k in _REQUIRED_METRICS)}",
        base_score=round(base_score, 1),
        severity=severity_rating(base_score),
        impact_subscore=round(max(impact, 0.0), 1),
        exploitability_subscore=round(exploitability, 1),
        metrics=metrics,
    )


def describe_metrics(metrics: Dict[str, str]) -> Dict[str, str]:
    """Human-readable labels for each metric value, for display in the UI."""
    return {key: _METRIC_LABELS[key][value] for key, value in metrics.items() if key in _METRIC_LABELS}
