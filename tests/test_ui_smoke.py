"""Smoke tests for the Streamlit dashboard application."""

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = Path(__file__).resolve().parent.parent / "ui" / "app.py"


def test_streamlit_dashboard_renders_without_exceptions() -> None:
    """Run ui/app.py via Streamlit AppTest and verify all tabs and metrics render cleanly."""
    at = AppTest.from_file(APP_PATH)
    at.run(timeout=20)
    assert not at.exception
    assert len(at.tabs) == 4
    metric_labels = {m.label: m.value for m in at.metric}
    assert metric_labels["ICAB Baseline Controls"] == "20"
    assert metric_labels["Assurance Rating"] == "Unsatisfactory"
