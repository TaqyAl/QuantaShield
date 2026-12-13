"""Data contract between Taqy (CBOM), Mohammed (risk) and Baqir (GUI).

The GUI reads ONE flat record per cryptographic asset. Field names below are
the proposal to agree on BEFORE building further. Change them here only.

Rules the GUI follows:
  * Missing / invalid risk_level  -> "unknown" (never shown as a confirmed risk)
  * Nothing is computed or guessed here: values are shown as produced upstream.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

# Field name -> meaning / owner
FIELDS = {
    "asset_id": "Stable unique id of the asset (Taqy / CBOM)",
    "asset_name": "Readable name, e.g. host:port or file path (Taqy)",
    "algorithm": "Algorithm or primitive, e.g. RSA-2048, ML-KEM-768 (Taqy)",
    "protocol": "Protocol, e.g. TLS 1.2, SSH, source-code (Alhasan / Taqy)",
    "source_type": "Discovery source: tls | ssh | code (Taqy)",
    "source": "Tool or module that found it (Taqy)",
    "location": "Where it is used: host:port or file:line (Taqy)",
    "scan_id": "Scan session identifier (Taqy)",
    "evidence": "Raw evidence text produced by the scanner (Alhasan / Taqy)",
    "risk_level": "critical | high | medium | low | unknown (Mohammed)",
    "risk_score": "Number 0-100 or empty (Mohammed)",
    "priority": "1 = act first ... n; empty = not prioritised (Mohammed)",
    "reason": "Why this risk level was given (Mohammed)",
    "recommended_action": "Advisory migration step (Mohammed)",
}

RISK_LEVELS = ("critical", "high", "medium", "low", "unknown")


def _to_float(value: Any) -> float | None:
    try:
        return float(value) if value not in (None, "") else None
    except (TypeError, ValueError):
        return None


def _to_int(value: Any) -> int | None:
    number = _to_float(value)
    return int(number) if number is not None else None


def normalize(record: dict) -> dict:
    """Return a record that has every contract field with a safe type."""
    out = {name: record.get(name) for name in FIELDS}
    for name in FIELDS:
        if out[name] is None or out[name] == "":
            out[name] = None
    level = str(out["risk_level"] or "").strip().lower()
    out["risk_level"] = level if level in RISK_LEVELS else "unknown"
    out["risk_score"] = _to_float(out["risk_score"])
    out["priority"] = _to_int(out["priority"])
    if out["asset_id"] is None:
        out["asset_id"] = out["asset_name"] or "unnamed-asset"
    out["asset_id"] = str(out["asset_id"])
    return out


def _from_cyclonedx(doc: dict) -> list[dict]:
    """Best-effort reader for a CycloneDX CBOM.

    Cryptographic assets are read from `components`. Extra fields are taken
    from component properties named `qs:<field>` (e.g. `qs:risk_level`).
    ASSUMPTION: confirm with Taqy how the final CBOM carries these.
    """
    rows = []
    for comp in doc.get("components", []):
        if comp.get("type") != "cryptographic-asset":
            continue
        row = {
            "asset_id": comp.get("bom-ref") or comp.get("name"),
            "asset_name": comp.get("name"),
        }
        algo = (comp.get("cryptoProperties") or {}).get("algorithmProperties", {})
        row["algorithm"] = comp.get("name") or algo.get("primitive")
        for prop in comp.get("properties", []):
            key = str(prop.get("name", ""))
            if key.startswith("qs:"):
                row[key[3:]] = prop.get("value")
        rows.append(row)
    return rows


def load_records(path: str | Path) -> list[dict]:
    """Load a JSON file and return normalised records.

    Accepted shapes: a list of records, {"assets": [...]}, or CycloneDX.
    """
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
    if isinstance(doc, list):
        rows = doc
    elif isinstance(doc, dict) and "assets" in doc:
        rows = doc["assets"]
    elif isinstance(doc, dict) and "components" in doc:
        rows = _from_cyclonedx(doc)
    else:
        raise ValueError("Unsupported CBOM file: expected list, 'assets' or 'components'.")
    return [normalize(r) for r in rows if isinstance(r, dict)]
