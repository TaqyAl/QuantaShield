from tor.vector_score.cbom_scorer import score_cbom
from tor.vector_score.report_generator import generate_report


def test_migration_plan_appears_in_report():
    cbom = {
        "components": [
            {
                "type": "cryptographic-asset",
                "name": "RSA-2048",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"primitive": "pke"},
                },
            }
        ]
    }

    scored_cbom = score_cbom(cbom)
    report = generate_report(scored_cbom)

    assert "## Migration Plan" in report
    assert "RSA-2048" in report
    assert "migration-required" in report
