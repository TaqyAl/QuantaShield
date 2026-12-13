"""QuantaShield readiness dashboard (Dashboard & Reports module).

Self-contained Flask blueprint. It only *reads* CBOM / risk data and never
changes scanners or the scorer.

Integration is one line in tor/gui/app.py (agree on it with Taqy first):

    from tor.gui.quantashield import register_quantashield
    register_quantashield(app)

Optional config:
    app.config["QS_CBOM_PATH"] = "/path/to/cbom.json"   # real data
Without it the dashboard shows bundled SAMPLE data and says so on screen.
"""
from .routes import bp, register_quantashield

__all__ = ["bp", "register_quantashield"]
