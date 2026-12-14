"""Offline end-to-end CBOM processing and all-or-error integration boundaries."""

import copy
from dataclasses import asdict
import hashlib
import inspect
import json
from pathlib import Path
from unittest.mock import Mock

from jsonschema import Draft7Validator, FormatChecker
import pytest
from referencing import Registry, Resource

from tor.vector_code.src.cbom_generator import generate_cbom
from tor.vector_network.testssl_to_cbom import generate_cbom as generate_tls
from tor.vector_network.testssl_to_cbom import parse_testssl_json
from tor.vector_network.zgrab2_to_cbom import generate_cbom as generate_ssh
from tor.vector_network.zgrab2_to_cbom import parse_zgrab2_ssh
from vector.cbom_aggregation import CBOMAggregationError, CBOMSource
from vector import cbom_pipeline as pipeline


DATA = Path(__file__).parent / "data"
SESSION = "local-scan-1"


@pytest.fixture(scope="module")
def validator():
    def offline(uri):
        raise AssertionError(f"unexpected schema retrieval: {uri}")

    registry = Registry(retrieve=offline)
    schemas = {}
    for name in ("bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"):
        schema = json.loads((DATA / "cyclonedx-1.6" / name).read_text(encoding="utf-8"))
        schemas[name] = schema
        resource = Resource.from_contents(schema)
        for uri in (schema["$id"], f"https://cyclonedx.org/schema/{name}"):
            registry = registry.with_resource(uri, resource)
    return Draft7Validator(schemas["bom-1.6.schema.json"], registry=registry,
                           format_checker=FormatChecker())


@pytest.fixture
def document():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {
            "type": "application", "name": "local fixture", "bom-ref": "app",
        }},
        "components": [{
            "type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "rsa",
            "cryptoProperties": {
                "assetType": "algorithm", "algorithmProperties": {
                    "primitive": "signature", "parameterSetIdentifier": "2048",
                },
            },
            "evidence": {"occurrences": [{"location": "local/sign.py", "line": 12}]},
        }],
        "dependencies": [{"ref": "app", "dependsOn": ["rsa"]}, {"ref": "rsa"}],
    }


def source(document, source_id="code", session=SESSION):
    return CBOMSource(source_id, session, document)


def run(validator, *sources):
    return pipeline.run_cbom_pipeline(sources, session_id=SESSION, validate=validator.validate)


def props(component):
    return {item["name"]: item["value"] for item in component.get("properties", [])}


def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values():
            yield from walk(child)
    elif isinstance(value, list):
        for child in value:
            yield from walk(child)


def assert_references_resolve(document):
    definitions = [node["bom-ref"] for node in walk(document) if "bom-ref" in node]
    assert len(definitions) == len(set(definitions))
    references = []
    for node in walk(document):
        for key in ("ref", "signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"):
            if key in node:
                references.append(node[key])
        for key in ("dependsOn", "provides", "algorithms", "cryptoRefArray",
                    "encr", "prf", "integ", "ke", "auth"):
            references.extend(node.get(key, []))
    assert set(references) <= set(definitions)


def test_single_inventory_produces_serializable_complete_result(document, validator):
    result = run(validator, source(document))
    assert isinstance(result, pipeline.CBOMPipelineResult)
    assert result.session_id == SESSION
    assert json.loads(json.dumps(asdict(result))) == asdict(result)
    validator.validate(result.aggregated_cbom)
    validator.validate(result.scored_cbom)
    assert result.asset_counts == {
        "source_documents": 1, "source_containers": 1, "components": 2,
        "cryptographic_assets": 1, "algorithm_assets": 1,
        "scored_algorithms": 1, "unscored_algorithms": 0,
        "by_asset_type": {"algorithm": 1},
    }
    assert result.classification_summary == {"quantum-vulnerable": 1}
    assert "**Algorithm components scored:** 1" in result.report_markdown
    assert "local/sign.py" in result.report_markdown and "L12" in result.report_markdown


def test_existing_code_and_tls_producers_reach_report(tmp_path, validator):
    path = generate_cbom(str(DATA / "sarif"), str(tmp_path), "pipeline-code")
    assert path is not None, "Existing cryptobom CLI is required"
    code = json.loads(Path(path).read_text(encoding="utf-8"))
    tls = generate_tls(parse_testssl_json([
        {"id": "TLS1_3", "finding": "offered"},
        {"id": "cipher-tls1_3_0", "finding": "TLS_AES_256_GCM_SHA384"},
        {"id": "cert_signatureAlgorithm_0", "finding": "RSA with SHA256"},
        {"id": "cert_keySize_0", "finding": "RSA 2048"},
    ]), "example.invalid", 443)
    before = copy.deepcopy([code, tls])
    result = run(validator, source(code), source(tls, "tls"))
    assert [code, tls] == before
    assert result.asset_counts == {
        "source_documents": 2, "source_containers": 2, "components": 9,
        "cryptographic_assets": 7, "algorithm_assets": 5,
        "scored_algorithms": 5, "unscored_algorithms": 0,
        "by_asset_type": {"algorithm": 5, "certificate": 1, "protocol": 1},
    }
    assert result.classification_summary == {
        "quantum-safe": 3, "quantum-vulnerable": 1, "unknown": 1,
    }
    assert "**Algorithm components scored:** 5" in result.report_markdown
    for document in (result.aggregated_cbom, result.scored_cbom):
        validator.validate(document)
        assert_references_resolve(document)
    assert len(result.source_provenance) == 2
    for comp in result.scored_cbom["components"]:
        assert props(comp)["quantashield:aggregation:session-id"] == SESSION


def test_each_stage_runs_exactly_once_and_validator_covers_scored_output(
    document, validator, monkeypatch,
):
    aggregate = Mock(wraps=pipeline.aggregate_cboms)
    score = Mock(wraps=pipeline.score_cbom)
    report = Mock(wraps=pipeline.generate_report)
    validate = Mock(wraps=validator.validate)
    monkeypatch.setattr(pipeline, "aggregate_cboms", aggregate)
    monkeypatch.setattr(pipeline, "score_cbom", score)
    monkeypatch.setattr(pipeline, "generate_report", report)
    result = pipeline.run_cbom_pipeline([source(document)], session_id=SESSION, validate=validate)
    assert aggregate.call_count == score.call_count == report.call_count == 1
    assert validate.call_count == 3  # input, aggregate, scored output
    assert score.call_args.args[0] == result.aggregated_cbom
    assert report.call_args.args[0] == result.scored_cbom


def test_collisions_dependencies_and_all_crypto_links_survive(document, validator):
    document["components"].extend([
        {"type": "cryptographic-asset", "name": "key", "bom-ref": "key",
         "cryptoProperties": {"assetType": "related-crypto-material",
                              "relatedCryptoMaterialProperties": {
                                  "type": "public-key", "algorithmRef": "rsa",
                                  "securedBy": {"algorithmRef": "rsa"}}}},
        {"type": "cryptographic-asset", "name": "certificate", "bom-ref": "cert",
         "cryptoProperties": {"assetType": "certificate", "certificateProperties": {
             "certificateFormat": "X.509", "signatureAlgorithmRef": "rsa",
             "subjectPublicKeyRef": "key"}}},
        {"type": "cryptographic-asset", "name": "protocol", "bom-ref": "protocol",
         "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
             "type": "tls", "cipherSuites": [{"name": "fixture", "algorithms": ["rsa"]}],
             "cryptoRefArray": ["rsa"],
             "ikev2TransformTypes": {key: ["rsa"] for key in ("encr", "prf", "integ", "ke", "auth")}}}},
    ])
    document["dependencies"][0]["provides"] = ["key"]
    result = run(validator, source(document), source(copy.deepcopy(document), "tls"))
    assert result.asset_counts["cryptographic_assets"] == 8
    for doc in (result.aggregated_cbom, result.scored_cbom):
        validator.validate(doc)
        assert_references_resolve(doc)
    assert result.scored_cbom["dependencies"] == result.aggregated_cbom["dependencies"]
    assert {c["bom-ref"] for c in result.scored_cbom["components"]} == {
        c["bom-ref"] for c in result.aggregated_cbom["components"]
    }


def test_provenance_and_inputs_are_independent(document, validator):
    document["metadata"]["properties"] = [{"name": "target", "value": "example.invalid"}]
    before = copy.deepcopy(document)
    result = run(validator, source(document))
    record = result.source_provenance[0]
    assert record["source_id"] == "code" and record["session_id"] == SESSION
    assert record["original_envelope"]["metadata"] == document["metadata"]
    assert record["document_sha256"] == hashlib.sha256(
        json.dumps(document, allow_nan=False, sort_keys=True).encode("utf-8")
    ).hexdigest()
    for key in ("metadata", "dependencies"):
        if key == "metadata":
            assert all(p in result.scored_cbom[key]["properties"]
                       for p in result.aggregated_cbom[key]["properties"])
        else:
            assert result.scored_cbom[key] == result.aggregated_cbom[key]
    result.scored_cbom["components"][1]["evidence"]["occurrences"][0]["line"] = 99
    record["original_envelope"]["metadata"]["component"]["name"] = "caller edit"
    assert result.aggregated_cbom["components"][1]["evidence"]["occurrences"][0]["line"] == 12
    assert document == before


@pytest.mark.parametrize("bad", [None, [], "not a JSON object", {"bomFormat": "CycloneDX"}])
def test_invalid_documents_fail_before_scoring(bad, validator, monkeypatch):
    score, report = Mock(), Mock()
    monkeypatch.setattr(pipeline, "score_cbom", score)
    monkeypatch.setattr(pipeline, "generate_report", report)
    with pytest.raises(pipeline.CBOMPipelineError) as caught:
        run(validator, source(bad))
    assert caught.value.stage == "aggregation"
    assert isinstance(caught.value.__cause__, CBOMAggregationError)
    score.assert_not_called()
    report.assert_not_called()


def test_mixed_sessions_fail_before_scoring(document, validator, monkeypatch):
    score = Mock()
    monkeypatch.setattr(pipeline, "score_cbom", score)
    with pytest.raises(pipeline.CBOMPipelineError, match="mixed scan sessions"):
        run(validator, source(document), source(document, "tls", "another-session"))
    score.assert_not_called()


@pytest.mark.parametrize("session", [None, "", "   "])
def test_session_is_required(document, validator, session):
    with pytest.raises(pipeline.CBOMPipelineError, match="session_id"):
        pipeline.run_cbom_pipeline([source(document)], session_id=session, validate=validator.validate)


def test_empty_sources_and_dangling_refs_are_rejected(document, validator):
    with pytest.raises(pipeline.CBOMPipelineError, match="non-empty sequence"):
        run(validator)
    document["dependencies"][0]["dependsOn"] = ["missing"]
    with pytest.raises(pipeline.CBOMPipelineError, match="unresolved internal reference"):
        run(validator, source(document))


def test_invalid_ssh_is_not_repaired_or_scored(validator):
    ssh = generate_ssh(parse_zgrab2_ssh({
        "domain": "example.invalid", "ip": "203.0.113.10", "data": {"ssh": {
            "result": {"server_key_exchange": {
                "kex_algorithms": ["curve25519-sha256"],
                "host_key_algorithms": ["ssh-ed25519"],
                "client_to_server_ciphers": ["aes256-gcm@openssh.com"],
                "client_to_server_macs": ["hmac-sha2-256"],
            }},
        }},
    }))
    before = copy.deepcopy(ssh)
    with pytest.raises(pipeline.CBOMPipelineError, match="schema validation failed"):
        run(validator, source(ssh, "ssh"))
    assert ssh == before


def test_trusted_validator_is_required(document, validator):
    for callback in (None, validator.is_valid):
        with pytest.raises(pipeline.CBOMPipelineError, match="validator"):
            pipeline.run_cbom_pipeline([source(document)], session_id=SESSION, validate=callback)
    assert inspect.signature(pipeline.run_cbom_pipeline).parameters["validate"].default is inspect.Parameter.empty


@pytest.mark.parametrize("location", ["component", "metadata"])
def test_prescored_inputs_are_explicitly_rejected(document, validator, monkeypatch, location):
    item = document["components"][0] if location == "component" else document["metadata"]
    name = "pqcmat:risk-classification" if location == "component" else "pqcmat:scored-at"
    item["properties"] = [{"name": name, "value": "previous assessment"}]
    score = Mock()
    monkeypatch.setattr(pipeline, "score_cbom", score)
    with pytest.raises(pipeline.CBOMPipelineError, match="previously scored") as caught:
        run(validator, source(document))
    assert caught.value.stage == "input"
    score.assert_not_called()


def test_scoring_failure_returns_no_partial_result(document, validator, monkeypatch):
    before = copy.deepcopy(document)
    error = RuntimeError("scorer unavailable")
    score, report = Mock(side_effect=error), Mock()
    monkeypatch.setattr(pipeline, "score_cbom", score)
    monkeypatch.setattr(pipeline, "generate_report", report)
    with pytest.raises(pipeline.CBOMPipelineError, match="scorer unavailable") as caught:
        run(validator, source(document))
    assert caught.value.stage == "scoring" and caught.value.__cause__ is error
    assert not hasattr(caught.value, "result")
    assert document == before
    report.assert_not_called()


def test_scored_output_must_pass_the_same_validator(document, validator, monkeypatch):
    real_score = pipeline.score_cbom

    def invalid_score(doc):
        scored = real_score(doc)
        scored["version"] = 0
        return scored

    report = Mock()
    monkeypatch.setattr(pipeline, "score_cbom", invalid_score)
    monkeypatch.setattr(pipeline, "generate_report", report)
    with pytest.raises(pipeline.CBOMPipelineError) as caught:
        run(validator, source(document))
    assert caught.value.stage == "validation"
    report.assert_not_called()


@pytest.mark.parametrize("change", [
    "name", "reference", "evidence", "component", "provenance",
    "missing_classification", "duplicate_classification",
])
def test_scoring_cannot_silently_change_inventory(document, validator, monkeypatch, change):
    real_score = pipeline.score_cbom
    before = copy.deepcopy(document)

    def corrupt(doc):
        scored = real_score(doc)
        item = scored["components"][1]
        if change == "name":
            item["name"] = "different asset"
        elif change == "reference":
            scored["dependencies"][0]["dependsOn"] = ["absent"]
        elif change == "evidence":
            item["evidence"]["occurrences"][0]["line"] = 99
        elif change == "component":
            scored["components"].pop()
        elif change == "provenance":
            scored["metadata"]["properties"][0]["value"] = "different-session"
        elif change == "missing_classification":
            item["properties"] = [p for p in item["properties"]
                                  if p["name"] != "pqcmat:risk-classification"]
        else:
            classification = next(p for p in item["properties"]
                                  if p["name"] == "pqcmat:risk-classification")
            item["properties"].append(copy.deepcopy(classification))
        return scored

    report = Mock()
    monkeypatch.setattr(pipeline, "score_cbom", corrupt)
    monkeypatch.setattr(pipeline, "generate_report", report)
    with pytest.raises(pipeline.CBOMPipelineError) as caught:
        run(validator, source(document))
    assert caught.value.stage == "scoring"
    assert document == before
    report.assert_not_called()


@pytest.mark.parametrize("result", [None, {}, "", "   "])
def test_invalid_report_results_are_failures(document, validator, monkeypatch, result):
    monkeypatch.setattr(pipeline, "generate_report", Mock(return_value=result))
    with pytest.raises(pipeline.CBOMPipelineError) as caught:
        run(validator, source(document))
    assert caught.value.stage == "reporting"


def test_reporting_failure_preserves_inputs(document, validator, monkeypatch):
    before = copy.deepcopy(document)

    def fail(doc):
        doc["components"].clear()
        raise RuntimeError("report renderer unavailable")

    monkeypatch.setattr(pipeline, "generate_report", fail)
    with pytest.raises(pipeline.CBOMPipelineError, match="report renderer unavailable") as caught:
        run(validator, source(document))
    assert caught.value.stage == "reporting"
    assert document == before
    assert not hasattr(caught.value, "result")


def test_empty_inventory_and_skipped_sentinel_are_counted_honestly(document, validator):
    document["components"][0]["name"] = "none"
    result = run(validator, source(document))
    assert result.classification_summary == {}
    assert result.asset_counts["algorithm_assets"] == 1
    assert result.asset_counts["unscored_algorithms"] == 1
    document["components"] = []
    document.pop("dependencies")
    result = run(validator, source(document))
    assert result.asset_counts["components"] == 1  # Only the source container.
    assert result.asset_counts["cryptographic_assets"] == 0
    assert "**Algorithm components scored:** 0" in result.report_markdown


def test_independent_invocations_do_not_share_results(document, validator):
    first = run(validator, source(document))
    second = run(validator, source(document))
    assert first.aggregated_cbom["serialNumber"] != second.aggregated_cbom["serialNumber"]
    first.scored_cbom["components"].clear()
    assert second.asset_counts["cryptographic_assets"] == 1
    assert len(second.scored_cbom["components"]) == 2


def test_optional_crypto_metadata_is_not_invented_or_dropped(document, validator):
    del document["components"][0]["cryptoProperties"]
    validator.validate(document)
    result = run(validator, source(document))
    assert result.asset_counts["cryptographic_assets"] == 1
    assert result.asset_counts["algorithm_assets"] == 0
    assert result.asset_counts["by_asset_type"] == {"unspecified": 1}
    assert "cryptoProperties" not in result.scored_cbom["components"][1]


def test_output_validator_cannot_return_a_predicate_result(document, validator, monkeypatch):
    def validate(doc):
        validator.validate(doc)
        if "pqcmat:scored-at" in props(doc.get("metadata", {})):
            return True

    report = Mock()
    monkeypatch.setattr(pipeline, "generate_report", report)
    with pytest.raises(pipeline.CBOMPipelineError, match="return None") as caught:
        pipeline.run_cbom_pipeline([source(document)], session_id=SESSION, validate=validate)
    assert caught.value.stage == "validation"
    report.assert_not_called()


def test_validator_gets_independent_copies(document, validator):
    before = copy.deepcopy(document)

    def validate(doc):
        validator.validate(doc)
        doc.clear()

    result = pipeline.run_cbom_pipeline([source(document)], session_id=SESSION, validate=validate)
    validator.validate(result.aggregated_cbom)
    validator.validate(result.scored_cbom)
    assert document == before


def test_reporting_gets_an_independent_copy(document, validator, monkeypatch):
    real_report = pipeline.generate_report

    def report(doc):
        markdown = real_report(doc)
        doc.clear()
        return markdown

    monkeypatch.setattr(pipeline, "generate_report", report)
    result = run(validator, source(document))
    validator.validate(result.scored_cbom)
    assert result.scored_cbom["components"]
    assert "**Algorithm components scored:** 1" in result.report_markdown
