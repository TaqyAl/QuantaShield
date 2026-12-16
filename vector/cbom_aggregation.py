"""Session-scoped aggregation of canonical, validated CycloneDX 1.6 inventories.

No files are discovered, no normalization is attempted, and no assets are deduplicated.
The caller supplies a trusted complete-schema validator; this module uses stdlib only.
"""

from collections.abc import Callable, Sequence
import copy
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
from urllib.parse import urlsplit
from uuid import uuid4


_PREFIX = "quantashield:aggregation:"
_ENVELOPE_KEYS = {
    "$schema", "bomFormat", "specVersion", "serialNumber", "version",
    "metadata", "components", "dependencies", "properties",
}
_UNSUPPORTED_COMPONENT_KEYS = {
    "components", "pedigree", "modelCard", "data", "releaseNotes", "signature",
}


class CBOMAggregationError(ValueError):
    """An invalid, ambiguous, or unsupported input cannot be aggregated safely."""


@dataclass(frozen=True)
class CBOMSource:
    """An explicitly selected document and its trusted scan-session identity."""

    source_id: str
    session_id: str
    document: dict


def _walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from _walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk(child)


def _json_snapshot(document, source_id):
    def check(value):
        if type(value) is dict:
            if any(type(key) is not str for key in value):
                raise ValueError("object keys must be strings")
            for child in value.values():
                check(child)
        elif type(value) is list:
            for child in value:
                check(child)
        elif type(value) not in (str, int, float, bool, type(None)):
            raise ValueError("documents must contain JSON values only")

    try:
        if type(document) is not dict:
            raise ValueError("document must be a JSON object")
        check(document)
        encoded = json.dumps(document, allow_nan=False, sort_keys=True)
        return json.loads(encoded), hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    except (ValueError, TypeError, RecursionError) as error:
        raise CBOMAggregationError(f"{source_id}: malformed JSON document: {error}") from error


def _validate(document, validator, label):
    try:
        # A validator must not normalize or otherwise mutate our working document.
        result = validator(copy.deepcopy(document))
    except Exception as error:
        path = "/" + "/".join(map(str, getattr(error, "absolute_path", [])))
        message = getattr(error, "message", str(error))
        raise CBOMAggregationError(
            f"{label}: schema validation failed at {path}: {message}"
        ) from error
    if result is not None:
        raise CBOMAggregationError("validator must return None or raise on invalid data")


def _profile(document, source_id):
    if document.get("bomFormat") != "CycloneDX" or document.get("specVersion") != "1.6":
        raise CBOMAggregationError(f"{source_id}: canonical CycloneDX 1.6 is required")
    unsupported = set(document) - _ENVELOPE_KEYS
    if unsupported:
        raise CBOMAggregationError(
            f"{source_id}: unsupported envelope fields: {sorted(unsupported)}"
        )
    if not isinstance(document.get("components"), list):
        raise CBOMAggregationError(f"{source_id}: components must be an explicit list")
    metadata = document.get("metadata", {})
    app = metadata.get("component")
    if app is not None and app.get("type") != "application":
        raise CBOMAggregationError(f"{source_id}: metadata.component must be an application")
    other_metadata = {key: value for key, value in metadata.items() if key != "component"}
    if any("bom-ref" in node for node in _walk(other_metadata)):
        raise CBOMAggregationError(
            f"{source_id}: unsupported definitions outside inventory/application"
        )
    for component in document["components"] + ([app] if app is not None else []):
        extra = set(component) & _UNSUPPORTED_COMPONENT_KEYS
        if extra:
            raise CBOMAggregationError(
                f"{source_id}: unsupported component fields: {sorted(extra)}"
            )
        if set(component.get("evidence", {})) - {"occurrences"}:
            raise CBOMAggregationError(f"{source_id}: only occurrence evidence is supported")
        for node in _walk(component):
            for reference in node.get("externalReferences", []):
                uri = reference["url"]
                try:
                    relative = not urlsplit(uri).scheme
                except ValueError as error:
                    raise CBOMAggregationError(
                        f"{source_id}: malformed external reference URI"
                    ) from error
                if relative or uri.lower().startswith("urn:cdx:"):
                    raise CBOMAggregationError(
                        f"{source_id}: relative and BOM-Link external references are unsupported"
                    )
    for node in _walk(document):
        if isinstance(node.get("name"), str) and node["name"].startswith(_PREFIX):
            raise CBOMAggregationError(
                f"{source_id}: reserved aggregation provenance already present"
            )


def _link_slots(document):
    """Yield only schema-defined reference fields, never arbitrary matching text."""
    for dependency in document.get("dependencies", []):
        yield dependency, "ref", False
        for key in ("dependsOn", "provides"):
            if key in dependency:
                yield dependency, key, True
    app = document.get("metadata", {}).get("component")
    components = document["components"] + ([app] if app is not None else [])
    for component in components:
        crypto = component.get("cryptoProperties", {})
        certificate = crypto.get("certificateProperties", {})
        material = crypto.get("relatedCryptoMaterialProperties", {})
        for owner, key in (
            (certificate, "signatureAlgorithmRef"),
            (certificate, "subjectPublicKeyRef"),
            (material, "algorithmRef"),
            (material.get("securedBy", {}), "algorithmRef"),
        ):
            if key in owner:
                yield owner, key, False
        protocol = crypto.get("protocolProperties", {})
        for suite in protocol.get("cipherSuites", []):
            if "algorithms" in suite:
                yield suite, "algorithms", True
        if "cryptoRefArray" in protocol:
            yield protocol, "cryptoRefArray", True
        for key in ("encr", "prf", "integ", "ke", "auth"):
            transforms = protocol.get("ikev2TransformTypes", {})
            if key in transforms:
                yield transforms, key, True


def _namespace(document, source_id, index):
    app = document.get("metadata", {}).get("component")
    definitions = document["components"] + ([app] if app is not None else [])
    ref_map = {}
    for node in _walk(definitions):
        if "bom-ref" not in node:
            continue
        ref = node["bom-ref"]
        if not isinstance(ref, str) or not ref or ref in ref_map:
            raise CBOMAggregationError(f"{source_id}: missing or duplicate bom-ref definition")
        ref_map[ref] = f"qs:{index}:{ref}"
    dep_refs = [entry["ref"] for entry in document.get("dependencies", [])]
    if len(dep_refs) != len(set(dep_refs)):
        raise CBOMAggregationError(f"{source_id}: duplicate dependency ref entries")
    slots = list(_link_slots(document))
    for owner, key, many in slots:
        for ref in owner[key] if many else [owner[key]]:
            if ref not in ref_map:
                raise CBOMAggregationError(f"{source_id}: unresolved internal reference {ref!r}")
    for node in _walk(definitions):
        if "bom-ref" in node:
            node["bom-ref"] = ref_map[node["bom-ref"]]
    for owner, key, many in slots:
        owner[key] = [ref_map[ref] for ref in owner[key]] if many else ref_map[owner[key]]
    return ref_map


def _tag(component, source_id, session_id, original_ref):
    properties = component.setdefault("properties", [])
    properties.extend([
        {"name": _PREFIX + "source-id", "value": source_id},
        {"name": _PREFIX + "session-id", "value": session_id},
    ])
    if original_ref is not None:
        properties.append({"name": _PREFIX + "original-bom-ref", "value": original_ref})


def aggregate_cboms(
    sources: Sequence[CBOMSource],
    *,
    session_id: str,
    validate: Callable[[dict], None],
) -> dict:
    """Aggregate explicitly selected canonical documents from one scan session.

    ``validate`` must be a trusted full CycloneDX 1.6 schema validator that returns
    None on success and raises on failure (e.g. Draft7Validator.validate). It is
    called on every input and the result. No network or optional library imports
    occur here. Invalid/unsupported documents cause CBOMAggregationError; no partial
    result is returned. See docs/CBOM_AGGREGATION.md for the supported profile.
    Relative URI and BOM-Link external references are rejected because their
    targets cannot safely be inferred after namespacing or changing BOM identity.
    """
    if not isinstance(session_id, str) or not session_id.strip():
        raise CBOMAggregationError("a non-empty session_id is required")
    if not callable(validate):
        raise CBOMAggregationError("a complete CycloneDX 1.6 validator is required")
    if not isinstance(sources, Sequence) or isinstance(sources, (str, bytes)) or not sources:
        raise CBOMAggregationError("sources must be a non-empty sequence of CBOMSource")
    seen_sources = set()
    prepared = []
    for source in sources:
        if not isinstance(source, CBOMSource):
            raise CBOMAggregationError("each input must be a CBOMSource")
        if not isinstance(source.source_id, str) or not source.source_id.strip():
            raise CBOMAggregationError("each source_id must be a non-empty string")
        if source.source_id in seen_sources:
            raise CBOMAggregationError(f"duplicate source_id: {source.source_id}")
        if source.session_id != session_id:
            raise CBOMAggregationError(f"{source.source_id}: mixed scan sessions are forbidden")
        seen_sources.add(source.source_id)
        document, digest = _json_snapshot(source.document, source.source_id)
        _validate(document, validate, source.source_id)
        _profile(document, source.source_id)
        prepared.append((source, document, digest))

    output = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "component": {
                "type": "application", "name": "QuantaShield aggregate",
                "bom-ref": "qs:aggregate",
            },
            "properties": [{"name": _PREFIX + "session-id", "value": session_id}],
        },
        "components": [],
    }
    dependencies = []
    for index, (source, document, digest) in enumerate(prepared):
        envelope = {
            key: copy.deepcopy(value) for key, value in document.items()
            if key not in {"components", "dependencies"}
        }
        original_components = [item.get("bom-ref") for item in document["components"]]
        original_app = document.get("metadata", {}).get("component", {}).get("bom-ref")
        ref_map = _namespace(document, source.source_id, index)
        app = document.get("metadata", {}).get("component")
        if app is None:
            app = {"type": "application", "name": source.source_id}
        app.setdefault("bom-ref", f"qs:source:{index}")
        _tag(app, source.source_id, session_id, original_app)
        output["components"].append(app)
        for component_index, (component, original_ref) in enumerate(
            zip(document["components"], original_components)
        ):
            component.setdefault("bom-ref", f"qs:component:{index}:{component_index}")
            _tag(component, source.source_id, session_id, original_ref)
            output["components"].append(component)
        dependencies.extend(document.get("dependencies", []))
        record = {
            "source_id": source.source_id, "session_id": session_id,
            "document_sha256": digest, "original_envelope": envelope,
            "source_component_ref": app["bom-ref"], "ref_map": ref_map,
        }
        output["metadata"]["properties"].append({
            "name": _PREFIX + "source", "value": json.dumps(record, sort_keys=True),
        })
    if any("dependencies" in document for _, document, _ in prepared):
        output["dependencies"] = dependencies
    _validate(output, validate, "aggregate output")
    return output
