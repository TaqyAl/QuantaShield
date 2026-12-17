import copy

from tor.vector_score.migration_planner import generate_migration_plan


def make_component(name, classification, risk_score):
    return {
        "name": name,
        "bom-ref": name,
        "cryptoProperties": {"assetType": "algorithm"},
        "properties": [
            {"name": "pqcmat:risk-classification", "value": classification},
            {"name": "pqcmat:risk-score", "value": risk_score},
            {"name": "pqcmat:recommended-migration", "value": "ML-KEM-768"},
            {"name": "pqcmat:rationale", "value": "Test rationale"},
        ],
    }


def test_generates_migration_plan():
    cbom = {
        "components": [
            make_component("RSA-2048", "quantum-vulnerable", "high")
        ]
    }

    plan = generate_migration_plan(cbom)

    assert plan["summary"]["total_algorithms"] == 1
    assert plan["summary"]["high_priority"] == 1
    assert plan["migrations"][0]["component"] == "RSA-2048"
    assert plan["migrations"][0]["status"] == "migration-required"


def test_quantum_safe_algorithm_requires_no_action():
    cbom = {
        "components": [
            make_component("ML-KEM-768", "quantum-safe", "none")
        ]
    }

    plan = generate_migration_plan(cbom)

    assert plan["summary"]["no_action_required"] == 1
    assert plan["migrations"][0]["status"] == "no-action-required"


def test_non_algorithm_components_are_ignored():
    cbom = {
        "components": [
            {"name": "Application", "type": "application"}
        ]
    }

    plan = generate_migration_plan(cbom)

    assert plan["summary"]["total_algorithms"] == 0
    assert plan["migrations"] == []


def test_unknown_algorithm_has_high_priority():
    cbom = {
        "components": [
            make_component("Unknown-Algorithm", "unknown", "high")
        ]
    }

    plan = generate_migration_plan(cbom)

    assert plan["summary"]["high_priority"] == 1


def test_original_cbom_is_not_modified():
    cbom = {
        "components": [
            make_component("RSA-2048", "quantum-vulnerable", "high")
        ]
    }
    original = copy.deepcopy(cbom)

    generate_migration_plan(cbom)

    assert cbom == original


def test_recommended_migration_is_preserved():
    cbom = {
        "components": [
            make_component("RSA-2048", "quantum-vulnerable", "high")
        ]
    }

    plan = generate_migration_plan(cbom)

    assert plan["migrations"][0]["recommended_migration"] == "ML-KEM-768"
