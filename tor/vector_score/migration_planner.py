"""
migration_planner.py — Generates quantum-safe cryptographic migration plans.

Consumes a scored CycloneDX CBOM and produces a structured migration plan.
The input CBOM is never mutated.
"""

from __future__ import annotations

from collections import Counter


_PRIORITY_MAP = {
    "quantum-vulnerable": "high",
    "non-hybrid": "high",
    "classically-deprecated": "high",
    "unknown": "high",
    "hybrid": "medium",
    "quantum-safe": "none",
}

_RISK_PRIORITY = {
    "high": "high",
    "medium": "medium",
    "low": "low",
    "none": "none",
}


def _get_properties(component: dict) -> dict:
    """Extract pqcmat properties from a CBOM component."""
    result = {}

    for prop in component.get("properties", []):
        name = prop.get("name", "")
        if name.startswith("pqcmat:"):
            key = name.removeprefix("pqcmat:")
            value = prop.get("value", "")

            if key == "reference":
                result.setdefault(key, []).append(value)
            else:
                result[key] = value

    return result


def _get_priority(classification: str, risk_score: str) -> str:
    """Determine migration priority using classification and risk score."""
    classification_priority = _PRIORITY_MAP.get(classification, "high")
    risk_priority = _RISK_PRIORITY.get(risk_score, "high")

    levels = {"none": 0, "low": 1, "medium": 2, "high": 3}

    if levels[risk_priority] > levels[classification_priority]:
        return risk_priority

    return classification_priority


def generate_migration_plan(scored_cbom: dict) -> dict:
    """Generate a migration plan from a quantum-risk-scored CBOM.

    Args:
        scored_cbom: CBOM annotated by score_cbom().

    Returns:
        Dictionary containing migration summary and migration items.
        The original CBOM is never modified.
    """
    migrations = []

    for component in scored_cbom.get("components", []):
        crypto = component.get("cryptoProperties", {})

        if crypto.get("assetType") != "algorithm":
            continue

        properties = _get_properties(component)

        classification = properties.get(
            "risk-classification", "unknown"
        )
        risk_score = properties.get("risk-score", "high")

        priority = _get_priority(classification, risk_score)

        migration = {
            "component": component.get("name", "Unknown"),
            "bom_ref": component.get("bom-ref"),
            "classification": classification,
            "risk_score": risk_score,
            "priority": priority,
            "rationale": properties.get("rationale", ""),
            "recommended_migration": properties.get(
                "recommended-migration", ""
            ),
            "references": properties.get("reference", []),
            "status": (
                "no-action-required"
                if priority == "none"
                else "migration-required"
            ),
        }

        migrations.append(migration)

    priority_counts = Counter(
        item["priority"] for item in migrations
    )

    return {
        "planner_version": "0.1",
        "summary": {
            "total_algorithms": len(migrations),
            "high_priority": priority_counts["high"],
            "medium_priority": priority_counts["medium"],
            "low_priority": priority_counts["low"],
            "no_action_required": priority_counts["none"],
        },
        "migrations": migrations,
    }
