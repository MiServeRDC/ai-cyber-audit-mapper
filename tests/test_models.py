"""Unit tests for Pydantic audit data models and validation constraints."""

import pytest
from pydantic import ValidationError

from audit_mapper.models import (
    AssessmentResponse,
    AuditAssessment,
    AuditMetadata,
    Control,
    CrosswalkDocument,
    CrosswalkMapping,
    FrameworkDocument,
    FrameworkId,
    ImplementationStatus,
    MappingRelation,
    RiskItem,
    Severity,
)


def test_valid_framework_document() -> None:
    """Verify valid FrameworkDocument passes validation."""
    doc = FrameworkDocument(
        framework=FrameworkId.ICAB,
        name="Industrial Cyber Audit Baseline",
        version="1.0",
        description="Baseline controls for industrial suppliers.",
        controls=[
            Control(
                id="ICAB-GOV-01",
                framework=FrameworkId.ICAB,
                domain="Governance",
                title="Information Security Policy",
                objective="Establish board-approved security governance.",
                reference_standards=["ISO/IEC 27001:2022 A.5.1"],
                required_evidences=["Approved policy document"],
                ai_specific=False,
            )
        ],
    )
    assert doc.controls[0].id == "ICAB-GOV-01"


def test_framework_document_rejects_duplicate_and_mismatched_controls() -> None:
    """Reject duplicate control IDs and mismatched framework declarations."""
    ctrl = Control(
        id="ICAB-GOV-01",
        framework=FrameworkId.ICAB,
        domain="Governance",
        title="Security Policy",
        objective="Maintain security policy.",
    )
    with pytest.raises(ValidationError, match="Duplicate control id"):
        FrameworkDocument(
            framework=FrameworkId.ICAB,
            name="ICAB",
            version="1.0",
            description="Test framework",
            controls=[ctrl, ctrl],
        )

    wrong_fw_ctrl = Control(
        id="AIMS-01",
        framework=FrameworkId.ISO_42001,
        domain="Governance",
        title="AI Policy",
        objective="Establish AI policy.",
    )
    with pytest.raises(ValidationError, match="expected 'ICAB'"):
        FrameworkDocument(
            framework=FrameworkId.ICAB,
            name="ICAB",
            version="1.0",
            description="Test framework",
            controls=[wrong_fw_ctrl],
        )


def test_crosswalk_mapping_constraints() -> None:
    """Verify crosswalk validation rules for source requirement, self-map, and gap weights."""
    gap = CrosswalkMapping(
        mapping_id="MAP-GAP-1",
        source_control_id=None,
        target_control_id="AIMS-IMP-01",
        relation=MappingRelation.NET_NEW_AI_GAP,
        coverage_weight=0.0,
        rationale="AI system impact assessments are not covered in traditional cyber baselines.",
        integration_guidance="Add mandatory AI impact assessment gate before deployment.",
    )
    assert gap.source_control_id is None

    with pytest.raises(ValidationError, match="must specify source_control_id"):
        CrosswalkMapping(
            mapping_id="MAP-BAD-1",
            source_control_id=None,
            target_control_id="AIMS-GOV-01",
            relation=MappingRelation.EXTENDS,
            coverage_weight=0.6,
            rationale="Missing source control.",
            integration_guidance="Add source control.",
        )

    with pytest.raises(ValidationError, match="cannot map control"):
        CrosswalkMapping(
            mapping_id="MAP-BAD-2",
            source_control_id="AIMS-GOV-01",
            target_control_id="AIMS-GOV-01",
            relation=MappingRelation.EQUIVALENT,
            coverage_weight=1.0,
            rationale="Self mapping is invalid.",
            integration_guidance="Use distinct controls.",
        )

    with pytest.raises(ValidationError, match="coverage_weight must be <= 0.25"):
        CrosswalkMapping(
            mapping_id="MAP-BAD-3",
            source_control_id=None,
            target_control_id="AIMS-IMP-01",
            relation=MappingRelation.NET_NEW_AI_GAP,
            coverage_weight=0.8,
            rationale="High weight contradicts net_new_ai_gap.",
            integration_guidance="Lower weight or change relation.",
        )


def test_crosswalk_document_rejects_duplicate_mapping_ids() -> None:
    """Reject duplicate mapping_id values in CrosswalkDocument."""
    mapping = CrosswalkMapping(
        mapping_id="MAP-01",
        source_control_id="ICAB-GOV-01",
        target_control_id="AIMS-GOV-01",
        relation=MappingRelation.EXTENDS,
        coverage_weight=0.6,
        rationale="Extends governance policy.",
        integration_guidance="Include AI governance annex.",
    )
    with pytest.raises(ValidationError, match="Duplicate mapping_id"):
        CrosswalkDocument(
            version="1.0",
            description="Test crosswalk",
            mappings=[mapping, mapping],
        )


def test_assessment_response_and_risk_range_validation() -> None:
    """Verify out-of-range maturity levels, duplicate responses, and risk bounds fail."""
    with pytest.raises(ValidationError):
        AssessmentResponse(
            control_id="ICAB-GOV-01",
            status=ImplementationStatus.IMPLEMENTED,
            maturity_level=6,
        )

    resp = AssessmentResponse(
        control_id="ICAB-GOV-01",
        status=ImplementationStatus.IMPLEMENTED,
        maturity_level=4,
    )
    meta = AuditMetadata(
        audit_id="AUD-001",
        audit_date="2026-11-26",
        auditor="Internal Audit Team",
        supplier_name="Test Supplier",
        system_name="EO Classifier",
        scope="Full AI & Cyber Supply Chain Audit",
    )
    with pytest.raises(ValidationError, match="Duplicate assessment response"):
        AuditAssessment(metadata=meta, responses=[resp, resp])

    with pytest.raises(ValidationError):
        RiskItem(
            risk_id="RSK-01",
            title="Invalid likelihood",
            domain="Data",
            related_controls=["ICAB-DAT-01"],
            inherent_likelihood=7,
            inherent_impact=4,
            inherent_score=20,
            control_effectiveness=0.5,
            residual_score=10.0,
            risk_level=Severity.HIGH,
        )


def test_strict_model_forbids_extra_fields() -> None:
    """Ensure typos or unexpected keys in YAML inputs are rejected."""
    with pytest.raises(ValidationError):
        AssessmentResponse(
            control_id="ICAB-GOV-01",
            status=ImplementationStatus.IMPLEMENTED,
            maturity_level=3,
            unexpected_key="should fail",  # type: ignore[call-arg]
        )
