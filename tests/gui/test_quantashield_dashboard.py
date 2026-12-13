"""Tests for the QuantaShield dashboard. Run: poetry run pytest tests/gui -v"""
import json

from flask import Flask

from tor.gui.quantashield import register_quantashield
from tor.gui.quantashield.contract import FIELDS, load_records, normalize
from tor.gui.quantashield.export import to_csv
from tor.gui.quantashield.metrics import build_summary, phase_for


def make_client(config=None):
    app = Flask(__name__)
    app.config.update(config or {})
    register_quantashield(app)
    return app.test_client()


def test_normalize_unknown_when_risk_missing_or_invalid():
    assert normalize({"asset_id": "a"})["risk_level"] == "unknown"
    assert normalize({"asset_id": "a", "risk_level": "banana"})["risk_level"] == "unknown"
    assert normalize({"asset_id": "a", "risk_level": " HIGH "})["risk_level"] == "high"


def test_normalize_has_every_contract_field_and_safe_numbers():
    rec = normalize({"asset_id": "a", "risk_score": "oops", "priority": "2"})
    assert set(FIELDS) <= set(rec)
    assert rec["risk_score"] is None and rec["priority"] == 2


def test_unknown_is_counted_separately_from_risks():
    records = [normalize({"asset_id": "1", "risk_level": "high"}),
               normalize({"asset_id": "2"})]
    s = build_summary(records)
    assert s["total"] == 2 and s["by_risk"]["unknown"] == 1 and s["assessed"] == 1


def test_phase_labels():
    assert phase_for(1) == "Act first" and phase_for(2) == "Plan next"
    assert phase_for(9) == "Schedule later" and phase_for(None) == "Not prioritised"


def test_dashboard_shows_sample_banner_and_totals():
    page = make_client().get("/quantashield/")
    assert page.status_code == 200
    assert b"sample data" in page.data and b"Assets found" in page.data


def test_filter_by_risk_and_scan():
    client = make_client()
    html = client.get("/quantashield/assets?risk=critical").data.decode()
    assert "billing/crypto.py:42" in html and "app.example.test" not in html
    html = client.get("/quantashield/?scan_id=scan-B").data.decode()
    assert "scan-B" in html and "app.example.test" not in html


def test_asset_page_and_404():
    client = make_client()
    assert client.get("/quantashield/asset/tls-001").status_code == 200
    assert client.get("/quantashield/asset/does-not-exist").status_code == 404


def test_scanner_output_is_escaped():
    html = make_client().get("/quantashield/asset/tls-003").data.decode()
    assert "<script>alert(1)</script>" not in html and "&lt;script&gt;" in html


def test_roadmap_orders_by_priority():
    html = make_client().get("/quantashield/roadmap").data.decode()
    assert html.index("Act first") < html.index("Plan next")


def test_csv_export_matches_contract_and_blocks_formulas():
    csv_text = to_csv([normalize({"asset_id": "x", "reason": "=HYPERLINK(1)"})])
    assert csv_text.splitlines()[0].split(",") == list(FIELDS)
    assert "'=HYPERLINK(1)" in csv_text


def test_json_export_is_valid():
    resp = make_client().get("/quantashield/export.json")
    data = json.loads(resp.data)
    assert data["data_source"] == "sample" and len(data["assets"]) == 8


def test_bad_cbom_path_shows_message_not_crash(tmp_path=None):
    page = make_client({"QS_CBOM_PATH": "/no/such/file.json"}).get("/quantashield/")
    assert page.status_code == 200 and b"Could not read the CBOM file" in page.data


def test_loader_reads_cyclonedx(tmp_path=None):
    import tempfile, os
    doc = {"components": [{"type": "cryptographic-asset", "bom-ref": "c1", "name": "RSA-2048",
                           "properties": [{"name": "qs:risk_level", "value": "high"}]}]}
    with tempfile.TemporaryDirectory() as d:
        p = os.path.join(d, "cbom.json")
        with open(p, "w") as f:
            json.dump(doc, f)
        rec = load_records(p)[0]
    assert rec["asset_id"] == "c1" and rec["risk_level"] == "high"
