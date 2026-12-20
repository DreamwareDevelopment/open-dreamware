#!/usr/bin/env python3
"""Integer half-round-up scoring and risk-tier mapping for dreamware-audit.

Computes a 0-to-100 readiness score strictly over checks that ran and apply.
Checks marked `not_observed`, `not_applicable`, or `scored=False` are excluded
from the denominator and surfaced explicitly.

Weights and risk-tier cut points in `PUBLIC_DEFAULT_TIERS` are illustrative
public defaults. Risk tiers are descriptive triage bands only and never assert
legal compliance. Not legal advice.
"""

from __future__ import annotations

from typing import Any


SCORED_STATUSES = ("passed", "failed")
DISCLAIMER = "Not legal advice."
DEFAULTS_NOTE = "Illustrative public default weights and risk-tier thresholds."

PUBLIC_DEFAULT_TIERS: tuple[dict[str, Any], ...] = (
    {"key": "low", "label": "Low risk", "min": 85},
    {"key": "moderate", "label": "Moderate risk", "min": 65},
    {"key": "elevated", "label": "Elevated risk", "min": 40},
    {"key": "high", "label": "High risk", "min": 0},
)


def compute_score(checks: list[dict[str, Any]]) -> int | None:
    """Return 100 * passed_weight / total_weight with integer half-round-up.

    Half values always round up (for example, 62.5 -> 63 on every platform).
    Returns None when no check is scored.
    """
    total = 0
    passed = 0
    for check in checks:
        if not check.get("scored", True):
            continue
        status = check.get("status")
        if status not in SCORED_STATUSES:
            continue
        weight = int(check.get("weight", 1))
        if weight <= 0:
            continue
        total += weight
        if status == "passed":
            passed += weight
    if total == 0:
        return None
    return (200 * passed + total) // (2 * total)


def map_risk_tier(
    value: int | None,
    tiers: tuple[dict[str, Any], ...] | list[dict[str, Any]] = PUBLIC_DEFAULT_TIERS,
) -> dict[str, Any] | None:
    """Return the first tier dict whose minimum cut point `value` meets."""
    if value is None:
        return None
    for entry in tiers:
        if value >= entry["min"]:
            return dict(entry)
    return None


def excluded_check_ids(checks: list[dict[str, Any]]) -> list[str]:
    """Return IDs of checks excluded from the score denominator."""
    return [
        str(check["id"])
        for check in checks
        if not check.get("scored", True) or check.get("status") not in SCORED_STATUSES
    ]


def summarize_score(
    checks: list[dict[str, Any]],
    tiers: tuple[dict[str, Any], ...] | list[dict[str, Any]] = PUBLIC_DEFAULT_TIERS,
) -> dict[str, Any]:
    """Compute full score and risk-tier summary over deterministic checks."""
    value = compute_score(checks)
    matched_tier = map_risk_tier(value, tiers=tiers)

    passed_weight = 0
    total_weight = 0
    passed_checks = 0
    evaluated_checks = 0
    not_observed_checks = 0
    not_applicable_checks = 0

    for check in checks:
        status = check.get("status")
        if status == "not_observed":
            not_observed_checks += 1
            continue
        if status == "not_applicable":
            not_applicable_checks += 1
            continue
        if not check.get("scored", True) or status not in SCORED_STATUSES:
            continue
        weight = int(check.get("weight", 1))
        if weight <= 0:
            continue
        evaluated_checks += 1
        total_weight += weight
        if status == "passed":
            passed_checks += 1
            passed_weight += weight

    return {
        "score": value,
        "risk_tier_key": matched_tier["key"] if matched_tier else None,
        "risk_tier_label": matched_tier["label"] if matched_tier else "Not scored",
        "passed_weight": passed_weight,
        "total_weight": total_weight,
        "passed_checks": passed_checks,
        "evaluated_checks": evaluated_checks,
        "not_observed_checks": not_observed_checks,
        "not_applicable_checks": not_applicable_checks,
        "excluded_ids": excluded_check_ids(checks),
        "disclaimer": DISCLAIMER,
        "defaults_note": DEFAULTS_NOTE,
    }
