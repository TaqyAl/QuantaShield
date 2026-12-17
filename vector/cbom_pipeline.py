"""Process explicitly selected, unscored CBOM inventories from one session.

``run_cbom_pipeline(sources, session_id=..., validate=validator.validate)``
returns a CBOMPipelineResult only after aggregation, scoring, scored-document
validation and Markdown reporting all succeed. Inputs and the aggregate are
validated by the existing aggregator; the caller must supply a trusted complete
CycloneDX 1.6 validator returning None or raising, with offline schema resolution.
A no-op callback cannot establish schema compliance.

No files, directories, scanners or temporary paths are used. Session membership
is supplied by the caller and must come from its trusted scan record. Original
producer CBOMs are required: previously scored inputs are rejected because the
existing scorer appends annotations and the reporter reads the first annotation.
Invalid SSH is rejected by validation without repairs or evidence removal.

Counts distinguish top-level components (including source containers), discovered
cryptographic assets, algorithm assets and algorithms actually scored. The
classification summary counts annotated algorithms only, retaining the existing
catalog's category names. Empty/sentinel algorithms skipped by VECTOR are counted
as unscored rather than assigned an invented classification.
Assets without optional cryptoProperties use an "unspecified" count bucket;
their documents are kept unchanged.

Result dictionaries are caller-owned JSON data; use dataclasses.asdict(result)
to obtain a serializable envelope. Mutating a result never changes its inputs.
"""

from collections import Counter
from collections.abc import Callable, Sequence
import copy
from dataclasses import dataclass
import json

from vector_score.algorithm_classifier import VALID_CLASSIFICATIONS
from vector_score.cbom_scorer import score_cbom
from vector_score.report_generator import generate_report

from vector.cbom_aggregation import CBOMSource, aggregate_cboms


_PROVENANCE = "quantashield:aggregation:source"
_SCORING_PROPERTIES = {
    "pqcmat:risk-classification", "pqcmat:risk-score", "pqcmat:rationale",
    "pqcmat:recommended-migration", "pqcmat:reference",
    "pqcmat:scored-at", "pqcmat:scorer-version",
}


class CBOMPipelineError(ValueError):
    """A failed stage produces no result; the original exception is chained."""

    def __init__(self, stage: str, message: str) -> None:
        self.stage = stage
        super().__init__(f"{stage}: {message}")


@dataclass(frozen=True)
class CBOMPipelineResult:
    """Successful in-memory handoff; no partial or optional report is returned."""

    session_id: str
    aggregated_cbom: dict
    scored_cbom: dict
    report_markdown: str
    source_provenance: list[dict]
    asset_counts: dict
    classification_summary: dict[str, int]


def _restore_properties(original: dict, annotated: dict) -> None:
    """Remove only new scoring annotations from a comparison copy."""
    existing = original.get("properties", [])
    properties = annotated.get("properties", [])
    if properties[:len(existing)] != existing:
        raise ValueError("scoring replaced existing properties or provenance")
    if any(not prop["name"].startswith("pqcmat:")
           for prop in properties[len(existing):]):
        raise ValueError("scoring added unexpected non-scoring properties")
    if "properties" in original:
        annotated["properties"] = copy.deepcopy(existing)
    else:
        annotated.pop("properties", None)


def _check_inventory(aggregate: dict, scored: dict) -> None:
    restored = copy.deepcopy(scored)
    if len(restored.get("components", [])) != len(aggregate["components"]):
        raise ValueError("scoring changed the component count")
    _restore_properties(aggregate["metadata"], restored["metadata"])
    for original, annotated in zip(aggregate["components"], restored["components"]):
        if original.get("cryptoProperties", {}).get("assetType") == "algorithm":
            _restore_properties(original, annotated)
    if restored != aggregate:
        raise ValueError("scoring changed inventory, references or source evidence")


def _counts(scored: dict, source_count: int) -> tuple[dict, dict[str, int]]:
    assets = [item for item in scored["components"]
              if item["type"] == "cryptographic-asset"]
    algorithms = [item for item in assets
                  if item.get("cryptoProperties", {}).get("assetType") == "algorithm"]
    classifications = Counter()
    for item in algorithms:
        values = [prop["value"] for prop in item.get("properties", [])
                  if prop["name"] == "pqcmat:risk-classification"]
        if not values:
            name = item.get("name") or item["cryptoProperties"].get(
                "algorithmProperties", {}).get("variant", "")
            if name and name.strip().lower() != "none":
                raise ValueError(f"scoring omitted algorithm {item['bom-ref']!r}")
            continue
        if len(values) != 1 or values[0] not in VALID_CLASSIFICATIONS:
            raise ValueError(f"ambiguous or unsupported classification for {item['bom-ref']!r}")
        classifications[values[0]] += 1
    counts = {
        "source_documents": source_count,
        "source_containers": source_count,
        "components": len(scored["components"]),
        "cryptographic_assets": len(assets),
        "algorithm_assets": len(algorithms),
        "scored_algorithms": sum(classifications.values()),
        "unscored_algorithms": len(algorithms) - sum(classifications.values()),
        "by_asset_type": dict(sorted(Counter(
            item.get("cryptoProperties", {}).get("assetType", "unspecified")
            for item in assets
        ).items())),
    }
    return counts, dict(sorted(classifications.items()))


def run_cbom_pipeline(
    sources: Sequence[CBOMSource],
    *,
    session_id: str,
    validate: Callable[[dict], None],
) -> CBOMPipelineResult:
    """Aggregate once, score once and report once, or raise CBOMPipelineError.

    Error stages are aggregation, input, scoring, validation and reporting.
    The required validator is called by aggregation for every input and its
    output, then by this function for the scored CBOM. It receives independent
    copies. Scoring may only append its properties, preserving inventory and
    provenance; reporting receives a separate copy too. No shared state is used.
    """
    try:
        aggregate = aggregate_cboms(sources, session_id=session_id, validate=validate)
        provenance = [json.loads(prop["value"])
                      for prop in aggregate["metadata"]["properties"]
                      if prop["name"] == _PROVENANCE]
    except Exception as error:
        raise CBOMPipelineError("aggregation", str(error)) from error

    property_lists = [item.get("properties", []) for item in aggregate["components"]]
    property_lists.extend(record["original_envelope"].get("metadata", {}).get(
        "properties", []) for record in provenance)
    if any(prop["name"] in _SCORING_PROPERTIES
           for properties in property_lists for prop in properties):
        raise CBOMPipelineError("input", "previously scored sources require original producer CBOMs")

    try:
        scored = score_cbom(copy.deepcopy(aggregate))
    except Exception as error:
        raise CBOMPipelineError("scoring", str(error)) from error

    try:
        if validate(copy.deepcopy(scored)) is not None:
            raise ValueError("validator must return None or raise on invalid data")
    except Exception as error:
        raise CBOMPipelineError("validation", f"scored CBOM: {error}") from error

    try:
        _check_inventory(aggregate, scored)
        counts, classifications = _counts(scored, len(provenance))
    except Exception as error:
        raise CBOMPipelineError("scoring", str(error)) from error

    try:
        report = generate_report(copy.deepcopy(scored))
        if not isinstance(report, str) or not report.strip():
            raise ValueError("report generator must return non-empty Markdown")
    except Exception as error:
        raise CBOMPipelineError("reporting", str(error)) from error

    return CBOMPipelineResult(
        session_id=session_id,
        aggregated_cbom=aggregate,
        scored_cbom=scored,
        report_markdown=report,
        source_provenance=provenance,
        asset_counts=counts,
        classification_summary=classifications,
    )
