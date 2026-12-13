"""Report export helpers (CSV and JSON). Output mirrors the data contract."""
from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone

from .contract import FIELDS

# Spreadsheet apps run text that starts with these characters as a formula.
_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _safe_cell(value):
    if isinstance(value, str) and value.startswith(_FORMULA_PREFIXES):
        return "'" + value
    return "" if value is None else value


def to_csv(records: list[dict]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(list(FIELDS))
    for record in records:
        writer.writerow([_safe_cell(record[name]) for name in FIELDS])
    return buffer.getvalue()


def to_json(summary: dict, records: list[dict], *, is_sample: bool) -> str:
    return json.dumps({
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "data_source": "sample" if is_sample else "scan",
        "note": "Recommendations are advisory and need technical review.",
        "summary": {k: v for k, v in summary.items() if k != "top_priorities"},
        "assets": records,
    }, indent=2, ensure_ascii=False)
