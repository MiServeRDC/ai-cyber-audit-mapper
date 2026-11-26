"""Crosswalk coverage analysis, gap detection, and ISACA/IIA finding generation."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from audit_mapper.loader import FrameworkRegistry
from audit_mapper.models import (
    AssuranceRating,
    AuditAssessment,
    AuditFinding,
    CheckStatus,
    Control,
    ControlGap,
    CrosswalkMapping,
    DomainScore,
    EvidenceCheckResult,
    FrameworkCoverageSummary,
    FrameworkId,
    ImplementationStatus,
    MappingRelation,
    Severity,
)

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}

HIGH_CRITICALITY_DOMAINS: frozenset[str] = frozenset(
    {
        "Access & Identity",
        "Data Protection",
        "Logging & Incident Response",
        "AI Risk & Impact Assessment",
        "Transparency & Human Oversight",
        "Data & Third-Party Assurance",
        "MEASURE",
        "MANAGE",
    }
)


@dataclass(frozen=True)
class EffectiveControlState:
    """Computed control status after reconciling declarations against technical evidence."""

    control: Control
    declared_status: ImplementationStatus
    effective_status: ImplementationStatus
    maturity_level: int
    downgraded_by_evidence: bool
    reason: str


@dataclass(frozen=True)
class AnalysisSummary:
    """Intermediate analysis output before ISO 31000 risk register enrichment."""

    overall_rating: AssuranceRating
    overall_compliance_rate: float
    overall_maturity: float
    domain_scores: list[DomainScore]
    crosswalk_summaries: list[FrameworkCoverageSummary]
    gaps: list[ControlGap]
    findings: list[AuditFinding]
    effective_states: dict[str, EffectiveControlState]


def compute_crosswalk_coverage(
    registry: FrameworkRegistry,
    mappings: list[CrosswalkMapping],
    target_frameworks: tuple[FrameworkId, ...] = (
        FrameworkId.ISO_42001,
        FrameworkId.NIST_AI_RMF,
    ),
) -> list[FrameworkCoverageSummary]:
    """Compute how well baseline ICAB controls cover each target AI framework."""
    summaries: list[FrameworkCoverageSummary] = []

    for target_fw in target_frameworks:
        target_controls = registry.controls_for(target_fw)
        target_ids = {ctrl.id for ctrl in target_controls}

        best_per_target: dict[str, CrosswalkMapping] = {}
        for mapping in mappings:
            if mapping.target_control_id not in target_ids:
                continue
            if mapping.source_control_id is not None:
                source_fw = registry.get_control(mapping.source_control_id).framework
                if source_fw != FrameworkId.ICAB:
                    continue
            existing = best_per_target.get(mapping.target_control_id)
            if existing is None or mapping.coverage_weight > existing.coverage_weight:
                best_per_target[mapping.target_control_id] = mapping

        counts = defaultdict(int)
        total_weight = 0.0
        for ctrl in target_controls:
            best = best_per_target.get(ctrl.id)
            if best is None:
                counts[MappingRelation.NET_NEW_AI_GAP] += 1
            else:
                counts[best.relation] += 1
                total_weight += best.coverage_weight

        total = len(target_controls)
        mapped = total - counts[MappingRelation.NET_NEW_AI_GAP]
        avg_weight = round(total_weight / total, 3) if total else 0.0
        summaries.append(
            FrameworkCoverageSummary(
                target_framework=target_fw,
                total_target_controls=total,
                mapped_controls=mapped,
                equivalent_count=counts[MappingRelation.EQUIVALENT],
                extends_count=counts[MappingRelation.EXTENDS],
                supports_count=counts[MappingRelation.SUPPORTS],
                net_new_ai_gap_count=counts[MappingRelation.NET_NEW_AI_GAP],
                average_coverage_weight=avg_weight,
                coverage_percentage=round(avg_weight * 100.0, 1),
            )
        )

    return summaries


def reconcile_control_states(
    assessment: AuditAssessment,
    registry: FrameworkRegistry,
    evidence_checks: list[EvidenceCheckResult] | None = None,
) -> dict[str, EffectiveControlState]:
    """Combine supplier declarations with automated technical evidence verification."""
    checks_by_control: dict[str, list[EvidenceCheckResult]] = defaultdict(list)
    for check in evidence_checks or []:
        for cid in check.control_ids:
            checks_by_control[cid].append(check)

    states: dict[str, EffectiveControlState] = {}
    for resp in assessment.responses:
        control = registry.get_control(resp.control_id)
        effective_status = resp.status
        maturity = resp.maturity_level
        downgraded = False
        reasons: list[str] = []

        if resp.status == ImplementationStatus.NOT_IMPLEMENTED:
            reasons.append(resp.auditor_notes or "Control declared not implemented.")
        elif resp.status == ImplementationStatus.PARTIALLY_IMPLEMENTED:
            reasons.append(resp.auditor_notes or "Control only partially implemented.")

        for check in checks_by_control.get(resp.control_id, []):
            if check.status in (CheckStatus.FAIL, CheckStatus.MISSING):
                if effective_status != ImplementationStatus.NOT_APPLICABLE:
                    if effective_status == ImplementationStatus.IMPLEMENTED:
                        effective_status = ImplementationStatus.PARTIALLY_IMPLEMENTED
                        maturity = min(maturity, 2)
                    else:
                        maturity = min(maturity, 1)
                    downgraded = True
                reasons.append(f"[{check.check_id} {check.status.upper()}] {check.details}")
            elif (
                check.status == CheckStatus.WARN
                and effective_status == ImplementationStatus.IMPLEMENTED
            ):
                maturity = min(maturity, 3)
                reasons.append(f"[{check.check_id} WARN] {check.details}")

        states[resp.control_id] = EffectiveControlState(
            control=control,
            declared_status=resp.status,
            effective_status=effective_status,
            maturity_level=maturity,
            downgraded_by_evidence=downgraded,
            reason=" ".join(r.strip() for r in reasons if r.strip()) or "Verified compliant.",
        )

    return states


def compute_domain_scores(
    states: dict[str, EffectiveControlState],
) -> list[DomainScore]:
    """Aggregate compliance rates and maturity averages by framework and domain."""
    grouped: dict[tuple[FrameworkId, str], list[EffectiveControlState]] = defaultdict(list)
    for state in states.values():
        grouped[(state.control.framework, state.control.domain)].append(state)

    scores: list[DomainScore] = []
    for (framework, domain), items in grouped.items():
        applicable = [
            s for s in items if s.effective_status != ImplementationStatus.NOT_APPLICABLE
        ]
        implemented = sum(
            1 for s in applicable if s.effective_status == ImplementationStatus.IMPLEMENTED
        )
        partial = sum(
            1
            for s in applicable
            if s.effective_status == ImplementationStatus.PARTIALLY_IMPLEMENTED
        )
        not_impl = sum(
            1 for s in applicable if s.effective_status == ImplementationStatus.NOT_IMPLEMENTED
        )
        app_count = len(applicable)
        compliance_rate = (
            round(((implemented + 0.5 * partial) / app_count) * 100.0, 1) if app_count else 100.0
        )
        avg_maturity = (
            round(sum(s.maturity_level for s in applicable) / app_count, 2) if app_count else 0.0
        )

        scores.append(
            DomainScore(
                framework=framework,
                domain=domain,
                total_controls=len(items),
                applicable_controls=app_count,
                implemented_count=implemented,
                partial_count=partial,
                not_implemented_count=not_impl,
                compliance_rate=compliance_rate,
                average_maturity=avg_maturity,
            )
        )

    return scores


def _classify_gap_severity(state: EffectiveControlState, is_net_new_ai_gap: bool) -> Severity:
    """Assign finding severity based on evidence contradiction, status, and domain criticality."""
    if state.downgraded_by_evidence:
        if state.declared_status == ImplementationStatus.IMPLEMENTED:
            return Severity.CRITICAL
        return Severity.HIGH
    if state.effective_status == ImplementationStatus.NOT_IMPLEMENTED:
        if state.control.domain in HIGH_CRITICALITY_DOMAINS or is_net_new_ai_gap:
            return Severity.HIGH
        return Severity.MEDIUM
    if state.control.domain in HIGH_CRITICALITY_DOMAINS:
        return Severity.MEDIUM
    return Severity.LOW


def _target_days_for_severity(severity: Severity) -> int:
    """Return standard remediation SLA window in days by finding severity."""
    return {
        Severity.CRITICAL: 30,
        Severity.HIGH: 45,
        Severity.MEDIUM: 60,
        Severity.LOW: 90,
    }[severity]


def _owner_role_for_control(control: Control) -> str:
    """Map control domain to an accountable supplier remediation owner role."""
    domain = control.domain
    if domain in ("Governance", "Context & Leadership", "GOVERN"):
        return "AI & Security Governance Lead"
    if domain in ("Risk Management", "AI Risk & Impact Assessment", "MAP", "MANAGE"):
        return "Risk & Compliance Manager"
    if domain in ("Supply Chain Assurance", "Data & Third-Party Assurance"):
        return "Supply Chain Security Lead"
    if domain in ("Transparency & Human Oversight", "MEASURE"):
        return "Lead ML Engineer"
    return "Platform & Security Engineering Lead"


def extract_gaps_and_findings(
    states: dict[str, EffectiveControlState],
    mappings: list[CrosswalkMapping],
) -> tuple[list[ControlGap], list[AuditFinding]]:
    """Identify control gaps and generate prioritized ISACA/IIA-style findings."""
    guidance_by_control: dict[str, str] = {}
    net_new_ai_controls: set[str] = set()
    for mapping in mappings:
        if mapping.relation == MappingRelation.NET_NEW_AI_GAP:
            net_new_ai_controls.add(mapping.target_control_id)
        guidance_by_control.setdefault(mapping.target_control_id, mapping.integration_guidance)
        if mapping.source_control_id:
            guidance_by_control.setdefault(mapping.source_control_id, mapping.integration_guidance)

    gaps: list[ControlGap] = []
    findings: list[AuditFinding] = []
    finding_idx = 1

    for state in states.values():
        if state.effective_status not in (
            ImplementationStatus.PARTIALLY_IMPLEMENTED,
            ImplementationStatus.NOT_IMPLEMENTED,
        ):
            continue

        ctrl = state.control
        gaps.append(
            ControlGap(
                control_id=ctrl.id,
                framework=ctrl.framework,
                domain=ctrl.domain,
                title=ctrl.title,
                declared_status=state.declared_status,
                effective_status=state.effective_status,
                maturity_level=state.maturity_level,
                downgraded_by_evidence=state.downgraded_by_evidence,
                reason=state.reason,
            )
        )

        is_net_new = ctrl.id in net_new_ai_controls
        severity = _classify_gap_severity(state, is_net_new)
        source = "evidence_contradiction" if state.downgraded_by_evidence else "assessment_gap"
        title_prefix = (
            "Technical Evidence Contradiction"
            if state.downgraded_by_evidence
            else "Control Implementation Gap"
        )
        guidance = guidance_by_control.get(
            ctrl.id,
            f"Implement required artifacts for {ctrl.id}: {', '.join(ctrl.required_evidences)}.",
        )

        findings.append(
            AuditFinding(
                finding_id=f"FND-{finding_idx:03d}",
                title=f"{title_prefix}: {ctrl.title} ({ctrl.id})",
                control_ids=[ctrl.id],
                severity=severity,
                source=source,
                description=state.reason,
                recommendation=guidance,
                owner_role=_owner_role_for_control(ctrl),
                target_days=_target_days_for_severity(severity),
            )
        )
        finding_idx += 1

    findings.sort(key=lambda item: (SEVERITY_RANK[item.severity], item.finding_id))
    return gaps, findings


def determine_assurance_rating(
    overall_compliance_rate: float,
    findings: list[AuditFinding],
) -> AssuranceRating:
    """Compute overall ISACA/IIA assurance rating from compliance score and finding severities."""
    critical_count = sum(1 for f in findings if f.severity == Severity.CRITICAL)
    high_count = sum(1 for f in findings if f.severity == Severity.HIGH)

    if overall_compliance_rate < 50.0 or critical_count >= 2:
        return AssuranceRating.UNSATISFACTORY
    if overall_compliance_rate < 85.0 or critical_count == 1 or high_count >= 2:
        return AssuranceRating.NEEDS_IMPROVEMENT
    return AssuranceRating.SATISFACTORY


def analyze_audit(
    assessment: AuditAssessment,
    registry: FrameworkRegistry,
    mappings: list[CrosswalkMapping],
    evidence_checks: list[EvidenceCheckResult] | None = None,
) -> AnalysisSummary:
    """Execute end-to-end crosswalk coverage, gap detection, and finding generation."""
    crosswalk_summaries = compute_crosswalk_coverage(registry, mappings)
    effective_states = reconcile_control_states(assessment, registry, evidence_checks)
    domain_scores = compute_domain_scores(effective_states)

    applicable = [
        s
        for s in effective_states.values()
        if s.effective_status != ImplementationStatus.NOT_APPLICABLE
    ]
    if applicable:
        impl = sum(1 for s in applicable if s.effective_status == ImplementationStatus.IMPLEMENTED)
        part = sum(
            1
            for s in applicable
            if s.effective_status == ImplementationStatus.PARTIALLY_IMPLEMENTED
        )
        overall_compliance_rate = round(((impl + 0.5 * part) / len(applicable)) * 100.0, 1)
        overall_maturity = round(sum(s.maturity_level for s in applicable) / len(applicable), 2)
    else:
        overall_compliance_rate = 100.0
        overall_maturity = 0.0

    gaps, findings = extract_gaps_and_findings(effective_states, mappings)
    overall_rating = determine_assurance_rating(overall_compliance_rate, findings)

    return AnalysisSummary(
        overall_rating=overall_rating,
        overall_compliance_rate=overall_compliance_rate,
        overall_maturity=overall_maturity,
        domain_scores=domain_scores,
        crosswalk_summaries=crosswalk_summaries,
        gaps=gaps,
        findings=findings,
        effective_states=effective_states,
    )
