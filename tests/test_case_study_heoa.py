"""Integration tests for the Helios Earth Observation Analytics (HEOA) case study."""

from pathlib import Path

from audit_mapper.loader import load_assessment, load_crosswalk, load_frameworks
from audit_mapper.models import AssuranceRating, CheckStatus, Severity
from audit_mapper.report_generator import (
    build_audit_report_data,
    render_html_report,
    render_markdown_report,
)

CASE_STUDY_DIR = Path(__file__).resolve().parent.parent / "examples" / "helios_eo_analytics"


def test_helios_case_study_end_to_end_and_committed_outputs() -> None:
    """Verify HEOA case study runs end-to-end and committed sample reports stay in sync."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    assessment = load_assessment(CASE_STUDY_DIR / "assessment_input.yaml", registry)
    assert len(assessment.responses) == 52

    report = build_audit_report_data(
        assessment=assessment,
        registry=registry,
        mappings=mappings,
        artifacts_dir=CASE_STUDY_DIR / "artifacts",
    )

    assert report.overall_rating == AssuranceRating.UNSATISFACTORY
    checks = {c.check_id: c for c in report.evidence_checks}
    assert checks["EV-01"].status == CheckStatus.PASS
    assert checks["EV-02"].status == CheckStatus.PASS
    assert checks["EV-03A"].status == CheckStatus.PASS
    assert checks["EV-03B"].status == CheckStatus.FAIL
    assert checks["EV-03C"].status == CheckStatus.FAIL

    critical_controls = {
        cid for f in report.findings if f.severity == Severity.CRITICAL for cid in f.control_ids
    }
    assert {"ICAB-MON-01", "AIMS-MON-01", "AIMS-HUM-01"} <= critical_controls

    expected_md = render_markdown_report(report)
    expected_html = render_html_report(report)
    assert (CASE_STUDY_DIR / "output" / "audit_report.md").read_text(
        encoding="utf-8"
    ) == expected_md
    assert (CASE_STUDY_DIR / "output" / "audit_report.html").read_text(
        encoding="utf-8"
    ) == expected_html
