"""Aggregation contracts and full offline CycloneDX 1.6 validation."""

import copy
import json
from pathlib import Path

from jsonschema import Draft7Validator, FormatChecker
import pytest
from referencing import Registry, Resource

from tor.vector_code.src.cbom_generator import generate_cbom
from tor.vector_network.testssl_to_cbom import generate_cbom as generate_tls
from tor.vector_network.testssl_to_cbom import parse_testssl_json
from tor.vector_network.zgrab2_to_cbom import generate_cbom as generate_ssh
from tor.vector_network.zgrab2_to_cbom import parse_zgrab2_ssh
from tor.vector_score.cbom_scorer import score_cbom
from vector.cbom_aggregation import CBOMAggregationError, CBOMSource, aggregate_cboms


DATA = Path(__file__).parent / "data"
PREFIX = "quantashield:aggregation:"


@pytest.fixture(scope="module")
def validator():
    def no_network(uri):
        raise ValueError(f"schema retrieval is forbidden: {uri}")

    registry = Registry(retrieve=no_network)
    schemas = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schema = json.loads((DATA / "cyclonedx-1.6" / name).read_text(encoding="utf-8"))
        schemas[name] = schema
        resource = Resource.from_contents(schema)
        for uri in (schema["$id"], f"https://cyclonedx.org/schema/{name}"):
            registry = registry.with_resource(uri, resource)
    return Draft7Validator(
        schemas["bom-1.6.schema.json"], registry=registry, format_checker=FormatChecker()
    )


@pytest.fixture
def document():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "metadata": {
            "timestamp": "2026-12-03T00:00:00Z",
            "component": {"type": "application", "name": "local application", "bom-ref": "app"},
            "properties": [{"name": "target", "value": "example.invalid"}],
            "tools": [{"name": "synthetic fixture", "version": "1"}],
        },
        "properties": [{"name": "audit", "value": "local only"}],
        "components": [{
            "type": "cryptographic-asset", "name": "RSA", "bom-ref": "asset",
            "description": "asset", "properties": [{"name": "text", "value": "asset"}],
            "cryptoProperties": {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": "signature", "parameterSetIdentifier": "2048"},
            },
            "evidence": {"occurrences": [
                {"location": "local/sign.py", "line": 12, "additionalContext": "asset"},
                {"location": "local/sign.py", "line": 34},
            ]},
        }],
        "dependencies": [{"ref": "app", "dependsOn": ["asset"]}, {"ref": "asset"}],
    }


def source(document, source_id="code", session="scan-1"):
    return CBOMSource(source_id=source_id, session_id=session, document=document)


def aggregate(validator, *sources):
    return aggregate_cboms(list(sources), session_id="scan-1", validate=validator.validate)


def records(output):
    return [json.loads(prop["value"]) for prop in output["metadata"]["properties"]
            if prop["name"] == PREFIX + "source"]


def assets(output):
    return [item for item in output["components"] if item["type"] == "cryptographic-asset"]


def test_one_input_preserves_evidence_and_arbitrary_matching_text(document, validator):
    before = copy.deepcopy(document)
    output = aggregate(validator, source(document))
    validator.validate(output)
    assert document == before
    item = assets(output)[0]
    assert item["bom-ref"] == "qs:0:asset"
    assert item["description"] == "asset"
    assert item["properties"][0] == {"name": "text", "value": "asset"}
    assert item["evidence"] == before["components"][0]["evidence"]
    assert item["cryptoProperties"] == before["components"][0]["cryptoProperties"]


def test_duplicate_refs_across_two_inputs_are_namespaced_without_dedup(document, validator):
    second = copy.deepcopy(document)
    output = aggregate(validator, source(document, "code"), source(second, "tls"))
    validator.validate(output)
    assert len(assets(output)) == 2
    assert {item["bom-ref"] for item in assets(output)} == {"qs:0:asset", "qs:1:asset"}
    assert len({item["bom-ref"] for item in output["components"]}) == 4
    assert [entry["ref_map"]["app"] for entry in records(output)] == ["qs:0:app", "qs:1:app"]
    assert len(output["dependencies"]) == 4


def test_source_metadata_properties_and_identity_are_preserved(document, validator):
    output = aggregate(validator, source(document, "code-result.json"))
    record = records(output)[0]
    assert record["source_id"] == "code-result.json"
    assert record["session_id"] == "scan-1"
    assert record["original_envelope"]["metadata"] == document["metadata"]
    assert record["original_envelope"]["properties"] == document["properties"]
    assert record["original_envelope"]["serialNumber"] == document["serialNumber"]
    assert len(record["document_sha256"]) == 64
    assert record["source_component_ref"] == "qs:0:app"
    assert output["serialNumber"] != document["serialNumber"]


def test_dependencies_are_preserved_without_inventing_edges(document, validator):
    output = aggregate(validator, source(document))
    assert output["dependencies"] == [
        {"ref": "qs:0:app", "dependsOn": ["qs:0:asset"]}, {"ref": "qs:0:asset"}
    ]


def test_all_supported_crypto_relationships_are_remapped(document, validator):
    document["components"].extend([
        {"type": "cryptographic-asset", "name": "key", "bom-ref": "key",
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {
                                  "type": "public-key", "algorithmRef": "asset",
                                  "securedBy": {"algorithmRef": "asset"}}}},
        {"type": "cryptographic-asset", "name": "certificate", "bom-ref": "cert",
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
             "certificateFormat": "X.509", "signatureAlgorithmRef": "asset", "subjectPublicKeyRef": "key"}}},
        {"type": "cryptographic-asset", "name": "protocol", "bom-ref": "proto",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
             "type": "tls", "cipherSuites": [{"name": "synthetic", "algorithms": ["asset"]}],
             "cryptoRefArray": ["asset"],
             "ikev2TransformTypes": {key: ["asset"] for key in ("encr", "prf", "integ", "ke", "auth")}}}},
    ])
    document["dependencies"][0]["provides"] = ["key"]
    output = aggregate(validator, source(document))
    by_name = {item["name"]: item for item in assets(output)}
    material = by_name["key"]["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material["algorithmRef"] == material["securedBy"]["algorithmRef"] == "qs:0:asset"
    certificate = by_name["certificate"]["cryptoProperties"]["certificateProperties"]
    assert certificate["signatureAlgorithmRef"] == "qs:0:asset"
    assert certificate["subjectPublicKeyRef"] == "qs:0:key"
    protocol = by_name["protocol"]["cryptoProperties"]["protocolProperties"]
    assert protocol["cipherSuites"][0]["algorithms"] == ["qs:0:asset"]
    assert protocol["cryptoRefArray"] == ["qs:0:asset"]
    assert all(refs == ["qs:0:asset"] for refs in protocol["ikev2TransformTypes"].values())
    assert output["dependencies"][0]["provides"] == ["qs:0:key"]
    validator.validate(output)


def test_code_plus_tls_producers_aggregate_and_reach_scoring(tmp_path, validator):
    path = generate_cbom(str(DATA / "sarif"), str(tmp_path), "aggregation-test")
    assert path is not None, "Existing cryptobom CLI is required"
    code = json.loads(Path(path).read_text())
    tls = generate_tls(parse_testssl_json([
        {"id": "TLS1_3", "finding": "offered"},
        {"id": "cipher-tls1_3_0", "finding": "TLS_AES_256_GCM_SHA384"},
        {"id": "cert_signatureAlgorithm_0", "finding": "RSA with SHA256"},
        {"id": "cert_keySize_0", "finding": "RSA 2048"},
    ]), "example.invalid", 443)
    snapshots = copy.deepcopy([code, tls])
    output = aggregate(validator, source(code, "code"), source(tls, "tls"))
    assert [code, tls] == snapshots
    assert len(assets(output)) == len(code["components"]) + len(tls["components"])
    before = copy.deepcopy(output)
    scored = score_cbom(output)
    assert output == before
    validator.validate(scored)
    for original, annotated in zip(output["components"], scored["components"]):
        assert original["bom-ref"] == annotated["bom-ref"]
        assert original.get("evidence") == annotated.get("evidence")


def test_real_invalid_ssh_output_is_rejected_without_changes(validator):
    raw = {"domain": "example.invalid", "ip": "203.0.113.10", "data": {"ssh": {
        "port": 22, "result": {"server_key_exchange": {
            "kex_algorithms": ["curve25519-sha256"],
            "host_key_algorithms": ["ssh-ed25519"],
            "client_to_server_ciphers": ["aes256-gcm@openssh.com"],
            "client_to_server_macs": ["hmac-sha2-256"],
        }}}}}
    ssh = generate_ssh(parse_zgrab2_ssh(raw))
    before = copy.deepcopy(ssh)
    assert list(validator.iter_errors(ssh)), "Exercise the actual unsupported producer shape"
    with pytest.raises(CBOMAggregationError, match="ssh: schema validation failed"):
        aggregate(validator, source(ssh, "ssh"))
    assert ssh == before


@pytest.mark.parametrize("bad", [None, [], "not JSON", {"bomFormat": "CycloneDX"}])
def test_malformed_input_is_explicit(bad, validator):
    with pytest.raises(CBOMAggregationError):
        aggregate(validator, source(bad))


def test_empty_input_is_explicit(validator):
    with pytest.raises(CBOMAggregationError, match="non-empty sequence"):
        aggregate(validator)


def test_empty_inventory_is_not_confused_with_missing_input(validator):
    output = aggregate(validator, source({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}))
    assert assets(output) == []
    assert len(output["components"]) == 1  # Explicit source container, not a discovered asset.
    validator.validate(output)


def test_duplicate_refs_within_one_document_are_rejected(document, validator):
    duplicate = copy.deepcopy(document["components"][0])
    duplicate["name"] = "different asset with reused identity"
    document["components"].append(duplicate)
    with pytest.raises(CBOMAggregationError, match="duplicate bom-ref"):
        aggregate(validator, source(document))


def test_dangling_reference_does_not_bind_to_another_source(document, validator):
    second = copy.deepcopy(document)
    document["dependencies"][0]["dependsOn"] = ["only-in-second"]
    second["components"][0]["bom-ref"] = "only-in-second"
    second["dependencies"] = []
    before = copy.deepcopy(document)
    with pytest.raises(CBOMAggregationError, match="unresolved internal reference"):
        aggregate(validator, source(document), source(second, "tls"))
    assert document == before


def test_mixed_sessions_are_rejected(document, validator):
    with pytest.raises(CBOMAggregationError, match="mixed scan sessions"):
        aggregate(validator, source(document), source(document, "tls", "other-scan"))


def test_duplicate_source_ids_are_rejected(document, validator):
    with pytest.raises(CBOMAggregationError, match="duplicate source_id"):
        aggregate(validator, source(document), source(document))


@pytest.mark.parametrize("field,value", [("services", []), ("annotations", [])])
def test_valid_but_unsupported_envelope_fields_are_not_discarded(document, validator, field, value):
    document[field] = value
    validator.validate(document)
    with pytest.raises(CBOMAggregationError, match="unsupported envelope fields"):
        aggregate(validator, source(document))


def test_nested_components_are_explicitly_unsupported(document, validator):
    document["metadata"]["component"]["components"] = []
    with pytest.raises(CBOMAggregationError, match="unsupported component fields"):
        aggregate(validator, source(document))


def test_legacy_tokens_are_not_automatically_fixed(document, validator):
    document["components"][0]["type"] = "crypto-asset"
    with pytest.raises(CBOMAggregationError, match="schema validation failed"):
        aggregate(validator, source(document))
    assert document["components"][0]["type"] == "crypto-asset"


def test_missing_ids_are_assigned_without_colliding_with_supplied_ids(document, validator):
    document.pop("dependencies")
    del document["metadata"]["component"]["bom-ref"]
    del document["components"][0]["bom-ref"]
    output = aggregate(validator, source(document))
    assert len({item["bom-ref"] for item in output["components"]}) == 2
    assert "bom-ref" not in document["components"][0]


def test_validator_is_mandatory_and_used_for_output(document, validator):
    with pytest.raises(CBOMAggregationError, match="validator is required"):
        aggregate_cboms([source(document)], session_id="scan-1", validate=None)
    calls = []

    def validate(value):
        calls.append(value["metadata"]["component"]["name"])
        validator.validate(value)

    aggregate_cboms([source(document)], session_id="scan-1", validate=validate)
    assert calls == ["local application", "QuantaShield aggregate"]


def test_nan_and_python_only_values_are_rejected(document, validator):
    for value in (float("nan"), {1: "non-string key"}, ("tuple",)):
        document["metadata"]["custom"] = value
        with pytest.raises(CBOMAggregationError, match="malformed JSON"):
            aggregate(validator, source(document))


def test_reserved_provenance_and_reaggregation_are_explicit(document, validator):
    output = aggregate(validator, source(document))
    with pytest.raises(CBOMAggregationError, match="reserved aggregation provenance"):
        aggregate(validator, source(output))


def test_occurrence_identifiers_are_namespaced_but_evidence_text_is_preserved(document, validator):
    document["components"][0]["evidence"]["occurrences"][0]["bom-ref"] = "occurrence"
    output = aggregate(validator, source(document))
    occurrence = assets(output)[0]["evidence"]["occurrences"][0]
    assert occurrence["bom-ref"] == "qs:0:occurrence"
    assert occurrence["location"] == "local/sign.py"
    assert occurrence["additionalContext"] == "asset"
    assert records(output)[0]["ref_map"]["occurrence"] == "qs:0:occurrence"


def test_duplicate_dependency_entries_are_rejected(document, validator):
    document["dependencies"].append({"ref": "app", "dependsOn": []})
    with pytest.raises(CBOMAggregationError, match="duplicate dependency ref"):
        aggregate(validator, source(document))


def test_invalid_later_source_does_not_mutate_earlier_input(document, validator):
    invalid = copy.deepcopy(document)
    invalid["serialNumber"] = "invalid UUID"
    before = copy.deepcopy(document)
    with pytest.raises(CBOMAggregationError, match="tls: schema validation failed"):
        aggregate(validator, source(document), source(invalid, "tls"))
    assert document == before
    assert invalid["serialNumber"] == "invalid UUID"


def test_output_validation_failure_returns_no_partial_document(document, validator):
    def reject_output(value):
        validator.validate(value)
        if value["metadata"]["component"]["name"] == "QuantaShield aggregate":
            raise ValueError("output rejected")

    before = copy.deepcopy(document)
    with pytest.raises(CBOMAggregationError, match="aggregate output: schema validation failed"):
        aggregate_cboms([source(document)], session_id="scan-1", validate=reject_output)
    assert document == before


@pytest.mark.parametrize("session", ["", "   ", None])
def test_missing_session_identity_is_rejected(document, validator, session):
    with pytest.raises(CBOMAggregationError, match="non-empty session_id"):
        aggregate_cboms([source(document)], session_id=session, validate=validator.validate)


def test_predicate_is_not_accepted_as_a_schema_validator(document, validator):
    with pytest.raises(CBOMAggregationError, match="return None or raise"):
        aggregate_cboms([source(document)], session_id="scan-1", validate=validator.is_valid)


def test_metadata_tool_definitions_are_not_silently_archived_as_active_refs(document, validator):
    document["metadata"]["tools"] = {"components": [
        {"type": "application", "name": "tool", "bom-ref": "tool-ref"}
    ]}
    validator.validate(document)
    with pytest.raises(CBOMAggregationError, match="unsupported definitions outside"):
        aggregate(validator, source(document))


@pytest.mark.parametrize("uri", [
    "#asset",
    "../result.json#asset",
    "/result.json#asset",
    "//example.invalid/bom#asset",
    "urn:cdx:00000000-0000-4000-8000-000000000001/1#asset",
    "URN:CDX:00000000-0000-4000-8000-000000000001/1#asset",
])
def test_unsupported_reference_uris_are_rejected_without_stale_links(document, validator, uri):
    document["components"][0]["externalReferences"] = [{"type": "other", "url": uri}]
    validator.validate(document)
    before = copy.deepcopy(document)
    with pytest.raises(CBOMAggregationError, match="BOM-Link external references are unsupported"):
        aggregate(validator, source(document))
    assert document == before


def test_absolute_external_uri_is_preserved_without_rewriting_its_fragment(document, validator):
    uri = "https://example.invalid/reference#asset"
    document["components"][0]["externalReferences"] = [{"type": "documentation", "url": uri}]
    output = aggregate(validator, source(document))
    assert assets(output)[0]["externalReferences"][0]["url"] == uri
    validator.validate(output)
