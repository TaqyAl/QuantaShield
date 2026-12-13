"""Routes for the QuantaShield dashboard (all under /quantashield)."""
from __future__ import annotations

from pathlib import Path

from flask import (Blueprint, Response, abort, current_app, render_template,
                   request)

from . import export
from .contract import RISK_LEVELS, load_records
from .metrics import (build_summary, filter_records, group_by_phase,
                      roadmap_items)

SAMPLE_PATH = Path(__file__).parent / "sample_data" / "sample_cbom.json"

bp = Blueprint(
    "quantashield", __name__,
    url_prefix="/quantashield",
    template_folder="templates",
    static_folder="static",
)


def _load():
    """Return (records, is_sample, error). Never raises into the page."""
    path = current_app.config.get("QS_CBOM_PATH")
    is_sample = not path
    try:
        return load_records(path or SAMPLE_PATH), is_sample, None
    except (OSError, ValueError) as exc:
        current_app.logger.warning("QuantaShield: cannot load CBOM: %s", exc)
        return [], is_sample, "Could not read the CBOM file. Check QS_CBOM_PATH and the file format."


def _scoped():
    records, is_sample, error = _load()
    scan_id = request.args.get("scan_id") or None
    return filter_records(records, scan_id=scan_id), is_sample, error, scan_id


@bp.get("/")
def dashboard():
    records, is_sample, error, scan_id = _scoped()
    return render_template("quantashield/dashboard.html",
                           summary=build_summary(records), is_sample=is_sample,
                           error=error, scan_id=scan_id, risk_levels=RISK_LEVELS)


@bp.get("/assets")
def assets():
    records, is_sample, error, scan_id = _scoped()
    filters = {k: request.args.get(k) or None
               for k in ("risk", "algorithm", "protocol", "source_type")}
    rows = filter_records(records, **filters)
    return render_template("quantashield/assets.html", rows=rows, filters=filters,
                           is_sample=is_sample, error=error, scan_id=scan_id)


@bp.get("/asset/<path:asset_id>")
def asset(asset_id):
    records, is_sample, error, scan_id = _scoped()
    match = next((r for r in records if r["asset_id"] == asset_id), None)
    if match is None:
        abort(404)
    return render_template("quantashield/asset.html", a=match,
                           is_sample=is_sample, error=error, scan_id=scan_id)


@bp.get("/roadmap")
def roadmap():
    records, is_sample, error, scan_id = _scoped()
    groups = group_by_phase(roadmap_items(records))
    return render_template("quantashield/roadmap.html", groups=groups,
                           is_sample=is_sample, error=error, scan_id=scan_id)


@bp.get("/export.csv")
def export_csv():
    records, _, _, _ = _scoped()
    return Response(export.to_csv(records), mimetype="text/csv", headers={
        "Content-Disposition": "attachment; filename=quantashield-report.csv"})


@bp.get("/export.json")
def export_json():
    records, is_sample, _, _ = _scoped()
    return Response(export.to_json(build_summary(records), records, is_sample=is_sample),
                    mimetype="application/json", headers={
        "Content-Disposition": "attachment; filename=quantashield-report.json"})


def register_quantashield(app):
    """Attach the dashboard to an existing Flask app."""
    app.register_blueprint(bp)
    return app
