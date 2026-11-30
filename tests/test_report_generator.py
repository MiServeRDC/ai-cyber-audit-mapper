"""End-to-end tests for ISACA/IIA Markdown and HTML audit report generation."""

import json
from pathlib import Path

from audit_mapper.loader import load_crosswalk, load_frameworks
from audit_mapper.models import (
    AssessmentResponse,
    AuditAssessment,
    AuditMetadata,
    ImplementationStatus,
)
from audit_mapper.report_generator import (
    build_audit_report_data,
    export_reports,
)


def test_build_and_export_markdown_and_html_reports(tmp_path: Path) -> None:
    """Generate both Markdown and HTML reports and verify all required sections are present."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)

    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir()
    (artifacts_dir / "model_card.yaml").write_text(
        """
model_id: sentinel-ai-v1
version: "1.0.0"
intended_use: Satellite anomaly detection.
known_limitations: Cloud occlusion sensitivity.
human_oversight_protocol: Analyst review required.
evaluation_metrics:
  f1: 0.90
""".strip(),
        encoding="utf-8",
    )
    (artifacts_dir / "ai_bom.json").write_text(
        json.dumps(
            {
                "system_name": "Sentinel AI",
                "model_artifacts": [{"name": "model.onnx", "sha256": "a" * 64}],
                "datasets": [
                    {
                        "name": "eo-train",
                        "source": "Internal",
                        "license": "Proprietary",
                        "sha256": "b" * 64,
                    }
                ],
                "dependencies": ["onnxruntime==1.19.0"],
            }
        ),
        encoding="utf-8",
    )
    (artifacts_dir / "pipeline_config.yaml").write_text(
        """
encryption_at_rest: false
tls_enabled: true
human_approval_required: true
audit_logging:
  enabled: true
  retention_days: 365
drift_monitoring:
  enabled: true
""".strip(),
        encoding="utf-8",
    )

    assessment = AuditAssessment(
        metadata=AuditMetadata(
            audit_id="AUD-REP-01",
            audit_date="2026-11-30",
            auditor="Cyber Internal Audit",
            supplier_name="Orbital <Test> & Co.",
            system_name="Sentinel AI",
            scope="End-to-end report generation test",
        ),
        responses=[
            AssessmentResponse(
                control_id="ICAB-DAT-02",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=4,
                supplier_statement="Encrypted at rest.",
            ),
            AssessmentResponse(
                control_id="AIMS-RSK-02",
                status=ImplementationStatus.NOT_IMPLEMENTED,
                maturity_level=0,
            ),
        ],
    )

    report_data = build_audit_report_data(
        assessment=assessment,
        registry=registry,
        mappings=mappings,
        artifacts_dir=artifacts_dir,
    )
    out_dir = tmp_path / "output"
    md_path, html_path = export_reports(report_data, out_dir)

    assert md_path.is_file()
    assert html_path.is_file()

    md_text = md_path.read_text(encoding="utf-8")
    html_text = html_path.read_text(encoding="utf-8")

    for section in (
        "1. Executive Summary",
        "2. Framework Integration & Crosswalk Coverage",
        "3. Domain Maturity & Compliance Scorecard",
        "4. Technical Evidence Verification",
        "5. Audit Findings & Non-Conformities",
        "6. ISO 31000 Risk Register",
        "7. Prioritized Remediation Roadmap",
    ):
        assert section in md_text
        assert section.replace("&", "&amp;") in html_text

    assert "AUD-REP-01" in md_text
    assert "EV-03A" in md_text
    assert "Orbital &lt;Test&gt; &amp; Co." in html_text
    assert "{{" not in md_text and "{{" not in html_text
