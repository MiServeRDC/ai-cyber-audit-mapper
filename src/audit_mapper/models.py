"""Pydantic data models for cyber & AI audit frameworks, mappings, assessments, and risks."""

from __future__ import annotations

from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, model_validator


class FrameworkId(StrEnum):
    """Supported governance and security audit frameworks."""

    ICAB = "ICAB"
    ISO_42001 = "ISO_42001"
    NIST_AI_RMF = "NIST_AI_RMF"


class MappingRelation(StrEnum):
    """Semantic relationship between a baseline control and an AI framework control."""

    EQUIVALENT = "equivalent"
    EXTENDS = "extends"
    SUPPORTS = "supports"
    NET_NEW_AI_GAP = "net_new_ai_gap"


class Severity(StrEnum):
    """Standardized risk and audit finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class ImplementationStatus(StrEnum):
    """Supplier control implementation state."""

    IMPLEMENTED = "implemented"
    PARTIALLY_IMPLEMENTED = "partially_implemented"
    NOT_IMPLEMENTED = "not_implemented"
    NOT_APPLICABLE = "not_applicable"


class CheckStatus(StrEnum):
    """Outcome of an automated technical evidence check."""

    PASS = "pass"
    FAIL = "fail"
    WARN = "warn"
    MISSING = "missing"


class AssuranceRating(StrEnum):
    """Overall ISACA/IIA-style internal audit opinion."""

    SATISFACTORY = "Satisfactory"
    NEEDS_IMPROVEMENT = "Needs Improvement"
    UNSATISFACTORY = "Unsatisfactory"


class StrictModel(BaseModel):
    """Base model forbidding unexpected fields for strict schema validation."""

    model_config = ConfigDict(extra="forbid")


class Control(StrictModel):
    """Single auditable control or subcategory within a framework."""

    id: str = Field(..., min_length=2)
    framework: FrameworkId
    domain: str = Field(..., min_length=2)
    title: str = Field(..., min_length=3)
    objective: str = Field(..., min_length=5)
    reference_standards: list[str] = Field(default_factory=list)
    required_evidences: list[str] = Field(default_factory=list)
    ai_specific: bool = False


class FrameworkDocument(StrictModel):
    """Validated YAML representation of an entire control framework."""

    framework: FrameworkId
    name: str = Field(..., min_length=3)
    version: str = Field(..., min_length=1)
    description: str = Field(..., min_length=5)
    controls: list[Control] = Field(..., min_length=1)

    @model_validator(mode="after")
    def validate_controls_consistency(self) -> FrameworkDocument:
        """Ensure control IDs are unique and match the parent framework."""
        seen: set[str] = set()
        for control in self.controls:
            if control.id in seen:
                raise ValueError(f"Duplicate control id '{control.id}' in {self.framework}")
            seen.add(control.id)
            if control.framework != self.framework:
                raise ValueError(
                    f"Control '{control.id}' declares framework '{control.framework}', "
                    f"expected '{self.framework}'"
                )
        return self


class CrosswalkMapping(StrictModel):
    """Mapping between a baseline/source control and a target framework control."""

    mapping_id: str = Field(..., min_length=2)
    source_control_id: str | None = None
    target_control_id: str = Field(..., min_length=2)
    relation: MappingRelation
    coverage_weight: float = Field(..., ge=0.0, le=1.0)
    rationale: str = Field(..., min_length=5)
    integration_guidance: str = Field(..., min_length=5)

    @model_validator(mode="after")
    def validate_mapping_semantics(self) -> CrosswalkMapping:
        """Enforce valid source-target relationship and weight constraints."""
        if self.relation != MappingRelation.NET_NEW_AI_GAP and not self.source_control_id:
            raise ValueError(
                f"Mapping '{self.mapping_id}' with relation '{self.relation}' "
                "must specify source_control_id"
            )
        if self.source_control_id and self.source_control_id == self.target_control_id:
            raise ValueError(
                f"Mapping '{self.mapping_id}' cannot map control '{self.source_control_id}' "
                "to itself"
            )
        if self.relation == MappingRelation.NET_NEW_AI_GAP and self.coverage_weight > 0.25:
            raise ValueError(
                f"Mapping '{self.mapping_id}' is marked net_new_ai_gap; "
                "coverage_weight must be <= 0.25"
            )
        return self


class CrosswalkDocument(StrictModel):
    """Validated collection of crosswalk mappings."""

    version: str = Field(..., min_length=1)
    description: str = Field(..., min_length=5)
    mappings: list[CrosswalkMapping] = Field(..., min_length=1)

    @model_validator(mode="after")
    def validate_unique_mapping_ids(self) -> CrosswalkDocument:
        """Ensure all mapping IDs are unique."""
        seen: set[str] = set()
        for mapping in self.mappings:
            if mapping.mapping_id in seen:
                raise ValueError(f"Duplicate mapping_id '{mapping.mapping_id}'")
            seen.add(mapping.mapping_id)
        return self


class AssessmentResponse(StrictModel):
    """Auditor-verified assessment response for a single control."""

    control_id: str = Field(..., min_length=2)
    status: ImplementationStatus
    maturity_level: int = Field(..., ge=0, le=5)
    supplier_statement: str = ""
    auditor_notes: str = ""
    evidence_refs: list[str] = Field(default_factory=list)


class AuditMetadata(StrictModel):
    """Engagement metadata for an internal audit run."""

    audit_id: str = Field(..., min_length=2)
    audit_date: str = Field(..., min_length=4)
    auditor: str = Field(..., min_length=2)
    supplier_name: str = Field(..., min_length=2)
    system_name: str = Field(..., min_length=2)
    scope: str = Field(..., min_length=5)


class AuditAssessment(StrictModel):
    """Complete supplier assessment input file."""

    metadata: AuditMetadata
    responses: list[AssessmentResponse] = Field(..., min_length=1)

    @model_validator(mode="after")
    def validate_unique_control_responses(self) -> AuditAssessment:
        """Ensure each control is assessed at most once per engagement."""
        seen: set[str] = set()
        for resp in self.responses:
            if resp.control_id in seen:
                raise ValueError(f"Duplicate assessment response for control '{resp.control_id}'")
            seen.add(resp.control_id)
        return self


class EvidenceCheckResult(StrictModel):
    """Deterministic technical verification check on a supplier artifact."""

    check_id: str = Field(..., min_length=2)
    name: str = Field(..., min_length=3)
    control_ids: list[str] = Field(..., min_length=1)
    artifact_path: str = Field(..., min_length=1)
    status: CheckStatus
    details: str = Field(..., min_length=3)
    sha256: str | None = None


class AuditFinding(StrictModel):
    """Actionable audit finding or non-conformity."""

    finding_id: str = Field(..., min_length=2)
    title: str = Field(..., min_length=3)
    control_ids: list[str] = Field(..., min_length=1)
    severity: Severity
    source: str = Field(..., min_length=3)
    description: str = Field(..., min_length=5)
    recommendation: str = Field(..., min_length=5)
    owner_role: str = Field(..., min_length=2)
    target_days: int = Field(..., gt=0)


class RiskScenario(StrictModel):
    """Predefined ISO 31000 risk scenario linked to audit controls."""

    risk_id: str = Field(..., min_length=2)
    title: str = Field(..., min_length=3)
    domain: str = Field(..., min_length=2)
    description: str = Field(..., min_length=5)
    related_controls: list[str] = Field(..., min_length=1)
    inherent_likelihood: int = Field(..., ge=1, le=5)
    inherent_impact: int = Field(..., ge=1, le=5)


class RiskItem(StrictModel):
    """Evaluated risk register entry with inherent and residual ISO 31000 scores."""

    risk_id: str = Field(..., min_length=2)
    title: str = Field(..., min_length=3)
    domain: str = Field(..., min_length=2)
    related_controls: list[str] = Field(..., min_length=1)
    inherent_likelihood: int = Field(..., ge=1, le=5)
    inherent_impact: int = Field(..., ge=1, le=5)
    inherent_score: int = Field(..., ge=1, le=25)
    control_effectiveness: float = Field(..., ge=0.0, le=1.0)
    residual_score: float = Field(..., ge=0.0, le=25.0)
    risk_level: Severity


class DomainScore(StrictModel):
    """Aggregated compliance and maturity metrics for a single domain."""

    framework: FrameworkId
    domain: str
    total_controls: int = Field(..., ge=0)
    applicable_controls: int = Field(..., ge=0)
    implemented_count: int = Field(..., ge=0)
    partial_count: int = Field(..., ge=0)
    not_implemented_count: int = Field(..., ge=0)
    compliance_rate: float = Field(..., ge=0.0, le=100.0)
    average_maturity: float = Field(..., ge=0.0, le=5.0)


class FrameworkCoverageSummary(StrictModel):
    """Crosswalk coverage breakdown from baseline ICAB to a target AI framework."""

    target_framework: FrameworkId
    total_target_controls: int = Field(..., ge=0)
    mapped_controls: int = Field(..., ge=0)
    equivalent_count: int = Field(..., ge=0)
    extends_count: int = Field(..., ge=0)
    supports_count: int = Field(..., ge=0)
    net_new_ai_gap_count: int = Field(..., ge=0)
    average_coverage_weight: float = Field(..., ge=0.0, le=1.0)
    coverage_percentage: float = Field(..., ge=0.0, le=100.0)


class ControlGap(StrictModel):
    """Control identified as partially implemented, missing, or downgraded by evidence."""

    control_id: str
    framework: FrameworkId
    domain: str
    title: str
    declared_status: ImplementationStatus
    effective_status: ImplementationStatus
    maturity_level: int = Field(..., ge=0, le=5)
    downgraded_by_evidence: bool = False
    reason: str


class AuditReportData(StrictModel):
    """Complete structured output produced by an audit run."""

    metadata: AuditMetadata
    overall_rating: AssuranceRating
    overall_compliance_rate: float = Field(..., ge=0.0, le=100.0)
    overall_maturity: float = Field(..., ge=0.0, le=5.0)
    domain_scores: list[DomainScore]
    crosswalk_summaries: list[FrameworkCoverageSummary]
    gaps: list[ControlGap]
    evidence_checks: list[EvidenceCheckResult]
    findings: list[AuditFinding]
    risk_register: list[RiskItem]
