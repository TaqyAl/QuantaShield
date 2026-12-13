"""Pure functions that turn records into dashboard numbers (no Flask here).

Every number returned can be traced back to records: the routes link each
count to a filtered asset list, so nothing on screen is a dead end.
"""
from __future__ import annotations

from collections import Counter

from .contract import RISK_LEVELS

# Presentation only: how priority numbers are grouped on the Roadmap page.
# ASSUMPTION: confirm the meaning of priority values with Mohammed.
PHASES = (
    (1, "Act first"),
    (2, "Plan next"),
    (3, "Schedule later"),
)


def phase_for(priority: int | None) -> str:
    if priority is None:
        return "Not prioritised"
    for limit, label in PHASES:
        if priority <= limit:
            return label
    return PHASES[-1][1]


def filter_records(records, *, risk=None, algorithm=None, protocol=None,
                   source_type=None, scan_id=None):
    def keep(r):
        return ((not risk or r["risk_level"] == risk)
                and (not algorithm or r["algorithm"] == algorithm)
                and (not protocol or r["protocol"] == protocol)
                and (not source_type or r["source_type"] == source_type)
                and (not scan_id or r["scan_id"] == scan_id))
    return [r for r in records if keep(r)]


def _count(records, key):
    counts = Counter((r[key] or "not reported") for r in records)
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


def build_summary(records: list[dict]) -> dict:
    total = len(records)
    by_risk = {level: 0 for level in RISK_LEVELS}
    for r in records:
        by_risk[r["risk_level"]] += 1
    assessed = total - by_risk["unknown"]
    return {
        "total": total,
        "by_risk": by_risk,
        "assessed": assessed,
        "assessed_pct": round(100 * assessed / total) if total else 0,
        "by_algorithm": _count(records, "algorithm"),
        "by_protocol": _count(records, "protocol"),
        "by_source_type": _count(records, "source_type"),
        "scan_ids": sorted({r["scan_id"] for r in records if r["scan_id"]}),
        "top_priorities": roadmap_items(records)[:5],
    }


def roadmap_items(records: list[dict]) -> list[dict]:
    """Assets that carry a recommended action, most urgent first."""
    items = [r for r in records if r["recommended_action"]]
    items.sort(key=lambda r: (r["priority"] is None, r["priority"] or 0,
                              -(r["risk_score"] or 0), r["asset_id"]))
    return items


def group_by_phase(items: list[dict]) -> list[tuple[str, list[dict]]]:
    groups: dict[str, list[dict]] = {}
    for item in items:
        groups.setdefault(phase_for(item["priority"]), []).append(item)
    order = [label for _, label in PHASES] + ["Not prioritised"]
    return [(label, groups[label]) for label in order if label in groups]
