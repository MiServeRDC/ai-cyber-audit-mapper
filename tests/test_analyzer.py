"""Unit tests for crosswalk coverage, gap analysis, and finding generation."""

from audit_mapper.analyzer import analyze_audit, compute_crosswalk_coverage
from audit_mapper.loader import load_crosswalk, load_frameworks
from audit_mapper.models import (
    AssessmentResponse,
    AssuranceRating,
    AuditAssessment,
    AuditMetadata,
    CheckStatus,
    EvidenceCheckResult,
    FrameworkId,
    ImplementationStatus,
    Severity,
)


def _sample_metadata() -> AuditMetadata:
    return AuditMetadata(
        audit_id="AUD-UNIT-01",
        audit_date="2026-11-26",
        auditor="Cyber Internal Audit",
        supplier_name="Orbital AI Test",
        system_name="EO Anomaly Detector",
        scope="Unit test scope",
    )


def test_crosswalk_coverage_on_builtin_frameworks() -> None:
    """Verify crosswalk summaries account for all 16 controls per target AI framework."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    summaries = compute_crosswalk_coverage(registry, mappings)

    by_fw = {s.target_framework: s for s in summaries}
    iso_sum = by_fw[FrameworkId.ISO_42001]
    nist_sum = by_fw[FrameworkId.NIST_AI_RMF]

    assert iso_sum.total_target_controls == 16
    assert iso_sum.net_new_ai_gap_count == 4
    assert iso_sum.mapped_controls == 12
    assert 30.0 < iso_sum.coverage_percentage < 70.0

    assert nist_sum.total_target_controls == 16
    assert nist_sum.net_new_ai_gap_count == 6
    assert nist_sum.mapped_controls == 10
    assert 20.0 < nist_sum.coverage_percentage < 60.0


def test_analyze_audit_all_compliant() -> None:
    """Verify fully implemented controls with passing evidence yield Satisfactory rating."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    assessment = AuditAssessment(
        metadata=_sample_metadata(),
        responses=[
            AssessmentResponse(
                control_id="ICAB-GOV-01",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=4,
            ),
            AssessmentResponse(
                control_id="AIMS-GOV-01",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=4,
            ),
        ],
    )
    checks = [
        EvidenceCheckResult(
            check_id="EV-TEST",
            name="Policy check",
            control_ids=["ICAB-GOV-01"],
            artifact_path="policy.yaml",
            status=CheckStatus.PASS,
            details="Policy verified.",
            sha256="abc123",
        )
    ]

    summary = analyze_audit(assessment, registry, mappings, checks)
    assert summary.overall_rating == AssuranceRating.SATISFACTORY
    assert summary.overall_compliance_rate == 100.0
    assert summary.overall_maturity == 4.0
    assert summary.gaps == []
    assert summary.findings == []


def test_analyze_audit_downgrades_contradicted_control_to_critical() -> None:
    """Verify failed technical evidence downgrades declared implemented control to CRITICAL."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    assessment = AuditAssessment(
        metadata=_sample_metadata(),
        responses=[
            AssessmentResponse(
                control_id="ICAB-DAT-02",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=5,
                supplier_statement="Encryption enabled everywhere.",
            ),
            AssessmentResponse(
                control_id="AIMS-RSK-02",
                status=ImplementationStatus.NOT_IMPLEMENTED,
                maturity_level=0,
            ),
        ],
    )
    checks = [
        EvidenceCheckResult(
            check_id="EV-03",
            name="Pipeline encryption check",
            control_ids=["ICAB-DAT-02"],
            artifact_path="artifacts/pipeline_config.yaml",
            status=CheckStatus.FAIL,
            details="encryption_at_rest is false in pipeline_config.yaml.",
            sha256="deadbeef",
        )
    ]

    summary = analyze_audit(assessment, registry, mappings, checks)
    assert summary.overall_rating == AssuranceRating.UNSATISFACTORY
    assert summary.overall_compliance_rate == 25.0

    dat_state = summary.effective_states["ICAB-DAT-02"]
    assert dat_state.downgraded_by_evidence is True
    assert dat_state.effective_status == ImplementationStatus.PARTIALLY_IMPLEMENTED
    assert dat_state.maturity_level == 2

    assert len(summary.findings) == 2
    assert summary.findings[0].severity == Severity.CRITICAL
    assert summary.findings[0].source == "evidence_contradiction"
    assert summary.findings[1].severity == Severity.HIGH


def test_analyze_audit_needs_improvement_with_single_critical_finding() -> None:
    """Verify high compliance with one critical evidence contradiction yields Needs Improvement."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    assessment = AuditAssessment(
        metadata=_sample_metadata(),
        responses=[
            AssessmentResponse(
                control_id="ICAB-GOV-01",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=4,
            ),
            AssessmentResponse(
                control_id="ICAB-IAM-01",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=4,
            ),
            AssessmentResponse(
                control_id="ICAB-DAT-02",
                status=ImplementationStatus.IMPLEMENTED,
                maturity_level=5,
            ),
        ],
    )
    checks = [
        EvidenceCheckResult(
            check_id="EV-03",
            name="Pipeline encryption check",
            control_ids=["ICAB-DAT-02"],
            artifact_path="artifacts/pipeline_config.yaml",
            status=CheckStatus.FAIL,
            details="encryption_at_rest is false.",
            sha256="deadbeef",
        )
    ]

    summary = analyze_audit(assessment, registry, mappings, checks)
    assert summary.overall_compliance_rate == 83.3
    assert summary.overall_rating == AssuranceRating.NEEDS_IMPROVEMENT
