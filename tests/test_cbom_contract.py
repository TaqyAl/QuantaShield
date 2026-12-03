"""Offline integration checks for VECTOR producers, scoring, and reports.

These checks cover the shared data contract, not the complete CycloneDX schema.
The code producer uses the existing cryptobom CLI and checked-in SARIF fixtures.
Network producers consume synthetic data in memory; no scanner is started.
"""

import copy
import json
from pathlib import Path
from uuid import UUID

import pytest

from tor.vector_code.src.cbom_generator import generate_cbom
from tor.vector_code.src.cbom_normaliser import normalise
from tor.vector_network.testssl_to_cbom import (
    generate_cbom as generate_tls_cbom,
    parse_testssl_json,
)
from tor.vector_network.zgrab2_to_cbom import (
    generate_cbom as generate_ssh_cbom,
    parse_zgrab2_ssh,
)
from tor.vector_score.algorithm_classifier import (
    VALID_CLASSIFICATIONS,
    VALID_RISK_SCORES,
)
from tor.vector_score.cbom_scorer import score_cbom
from tor.vector_score.report_generator import generate_report


DATA = Path(__file__).parent / "data"


def _code_inventory(output):
    path = generate_cbom(str(DATA / "sarif"), str(output), "contract-test")
    assert path is not None, "The existing cryptobom CLI must be available"
    return json.loads(Path(path).read_text(encoding="utf-8"))


def _tls_inventory():
    raw = [
        {"id": "TLS1_3", "finding": "offered"},
        {"id": "cipher-tls1_3_0", "finding": "TLS_AES_256_GCM_SHA384"},
        {"id": "cert_signatureAlgorithm_0", "finding": "RSA with SHA256"},
        {"id": "cert_keySize_0", "finding": "RSA 2048"},
    ]
    return generate_tls_cbom(parse_testssl_json(raw), "example.invalid", 443)


def _ssh_inventory():
    raw = {
        "domain": "example.invalid",
        "ip": "203.0.113.10",
        "data": {
            "ssh": {
                "port": 22,
                "protocol": "ssh",
                "result": {
                    "server_id": {"version": "2.0", "software": "local-fixture"},
                    "server_key_exchange": {
                        "kex_algorithms": ["curve25519-sha256"],
                        "host_key_algorithms": ["ssh-ed25519"],
                        "client_to_server_ciphers": ["aes256-gcm@openssh.com"],
                        "server_to_client_ciphers": ["aes256-gcm@openssh.com"],
                        "client_to_server_macs": ["hmac-sha2-256"],
                        "server_to_client_macs": ["hmac-sha2-256"],
                    },
                    "algorithm_selection": {
                        "dh_kex_algorithm": "curve25519-sha256",
                        "host_key_algorithm": "ssh-ed25519",
                        "client_to_server_alg_group": {
                            "cipher": "aes256-gcm@openssh.com",
                            "mac": "hmac-sha2-256",
                        },
                    },
                },
            }
        },
    }
    return generate_ssh_cbom(parse_zgrab2_ssh(raw))


@pytest.fixture(params=["code", "tls", "ssh"])
def inventory(request, tmp_path):
    if request.param == "code":
        return _code_inventory(tmp_path)
    if request.param == "tls":
        return _tls_inventory()
    return _ssh_inventory()


def _references(cbom):
    for dependency in cbom.get("dependencies", []):
        yield dependency["ref"]
        yield from dependency.get("dependsOn", [])
        yield from dependency.get("provides", [])
    for component in cbom["components"]:
        crypto = component.get("cryptoProperties", {})
        for properties in (
            crypto.get("certificateProperties", {}),
            crypto.get("relatedCryptoMaterialProperties", {}),
        ):
            for key in ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef"):
                if key in properties:
                    yield properties[key]
        # VECTOR's primitiveRefs extension also needs to survive integration.
        yield from crypto.get("algorithmProperties", {}).get("primitiveRefs", [])
        for suite in crypto.get("protocolProperties", {}).get("cipherSuites", []):
            yield from suite.get("algorithms", [])


def test_producers_emit_serializable_inventory(inventory):
    assert json.loads(json.dumps(inventory)) == inventory
    assert inventory["bomFormat"] == "CycloneDX"
    assert inventory["specVersion"] == "1.6"
    assert inventory["version"] >= 1
    assert UUID(inventory["serialNumber"]).urn == inventory["serialNumber"]
    assert inventory["metadata"]["component"]["type"] == "application"
    assert inventory["metadata"]["component"]["name"]
    assert inventory["components"]
    for component in inventory["components"]:
        assert component["type"] == "cryptographic-asset"
        assert component["name"]
        assert component["cryptoProperties"]["assetType"] in {
            "algorithm", "certificate", "protocol", "related-crypto-material"
        }


def test_producer_references_are_unique_and_resolve(inventory):
    refs = [component["bom-ref"] for component in inventory["components"]]
    app_ref = inventory["metadata"]["component"].get("bom-ref")
    if app_ref:
        refs.append(app_ref)
    assert all(isinstance(ref, str) and ref for ref in refs)
    assert len(refs) == len(set(refs))
    assert set(_references(inventory)) <= set(refs)


def test_scoring_preserves_inventory_and_source_evidence(inventory):
    before = copy.deepcopy(inventory)
    scored = score_cbom(inventory)
    assert inventory == before
    for key, value in before.items():
        if key not in {"components", "metadata"}:
            assert scored[key] == value
    for key, value in before["metadata"].items():
        if key != "properties":
            assert scored["metadata"][key] == value
    original_props = before["metadata"].get("properties", [])
    assert scored["metadata"]["properties"][:len(original_props)] == original_props
    assert len(scored["components"]) == len(before["components"])
    for original, annotated in zip(before["components"], scored["components"]):
        for key, value in original.items():
            if key != "properties":
                assert annotated[key] == value
        existing = original.get("properties", [])
        assert annotated.get("properties", [])[:len(existing)] == existing
        if original["cryptoProperties"]["assetType"] != "algorithm":
            assert annotated == original
    assert list(_references(scored)) == list(_references(before))


def test_scoring_exposes_fields_for_migration_and_dashboard(inventory):
    scored = score_cbom(inventory)
    for component in scored["components"]:
        if component["cryptoProperties"]["assetType"] != "algorithm":
            continue
        props = {item["name"]: item["value"] for item in component["properties"]}
        assert props["pqcmat:risk-classification"] in VALID_CLASSIFICATIONS
        assert props["pqcmat:risk-score"] in VALID_RISK_SCORES
        assert props["pqcmat:rationale"]
        assert props["pqcmat:recommended-migration"]
    metadata = {item["name"]: item["value"] for item in scored["metadata"]["properties"]}
    assert metadata["pqcmat:scored-at"]
    assert metadata["pqcmat:scorer-version"]


def test_scored_inventory_reaches_markdown_report(inventory):
    scored = score_cbom(inventory)
    report = generate_report(scored)
    assert isinstance(report, str) and report.strip()
    for component in scored["components"]:
        if component["cryptoProperties"]["assetType"] == "algorithm":
            assert component["name"] in report


def test_legacy_normalisation_preserves_material_links_and_existing_evidence():
    raw = json.loads((DATA / "sample-short-frmt-cbom.json").read_text(encoding="utf-8"))
    before = copy.deepcopy(raw)
    normalized = normalise(raw)
    assert raw == before
    assert [c["bom-ref"] for c in normalized["components"]] == [
        c["bom-ref"] for c in raw["components"]
    ]
    material = normalized["components"][2]["cryptoProperties"]
    assert material["assetType"] == "related-crypto-material"
    assert material["relatedCryptoMaterialProperties"]["type"] == "private-key"
    assert material["relatedCryptoMaterialProperties"]["algorithmRef"] == (
        raw["components"][2]["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]
    )
    assert normalized["components"][3]["evidence"] == raw["components"][3]["evidence"]


def test_legacy_locations_reach_scoring_and_report():
    raw = json.loads((DATA / "sample-short-frmt-cbom.json").read_text(encoding="utf-8"))
    raw["components"][0]["cryptoProperties"]["detectionContext"] = [
        {"filePath": "local/sign.py", "lineNumbers": [12]},
        {"filePath": "local/sign.py", "lineNumbers": [34]},
    ]
    scored = score_cbom(normalise(raw))
    occurrences = scored["components"][0]["evidence"]["occurrences"]
    assert {(item["location"], item["line"]) for item in occurrences} == {
        ("local/sign.py", 12), ("local/sign.py", 34)
    }
    report = generate_report(scored)
    assert "local/sign.py" in report
    assert "L12" in report
    assert "L34" in report
