"""ISO 31000-aligned quantitative risk engine for cyber and AI supply chain audits."""

from __future__ import annotations

from audit_mapper.analyzer import EffectiveControlState
from audit_mapper.models import (
    ImplementationStatus,
    RiskItem,
    RiskScenario,
    Severity,
)

DEFAULT_RISK_SCENARIOS: tuple[RiskScenario, ...] = (
    RiskScenario(
        risk_id="RSK-01",
        title="Training Data Poisoning & Unverified Dataset Provenance",
        domain="Data & AI Supply Chain",
        description=(
            "Compromised, mislabeled, or untrusted datasets distort model weights and cause "
            "targeted misclassifications in mission pipelines."
        ),
        related_controls=["ICAB-DAT-03", "AIMS-DAT-01", "AIMS-DAT-02", "NIST-MEA-2.7"],
        inherent_likelihood=4,
        inherent_impact=5,
    ),
    RiskScenario(
        risk_id="RSK-02",
        title="Uncontrolled Autonomous Decisions Without Human Oversight",
        domain="Human Oversight & Safety",
        description=(
            "Erroneous AI outputs propagate into operational workflows without human review "
            "or fail-safe deactivation mechanisms."
        ),
        related_controls=["AIMS-HUM-01", "AIMS-RSK-02", "NIST-MAP-3.4", "NIST-MAN-2.2"],
        inherent_likelihood=4,
        inherent_impact=5,
    ),
    RiskScenario(
        risk_id="RSK-03",
        title="Silent Model Drift & Sensor Distribution Degradation",
        domain="Operational Resilience",
        description=(
            "Changes in satellite sensor calibration, weather regimes, or seasonal clutter "
            "degrade inference accuracy undetected in production."
        ),
        related_controls=["ICAB-MON-02", "AIMS-MON-02", "NIST-MEA-2.5", "NIST-MAN-4.1"],
        inherent_likelihood=4,
        inherent_impact=4,
    ),
    RiskScenario(
        risk_id="RSK-04",
        title="Unencrypted Mission Datasets & Excessive Access Exposure",
        domain="Data Protection & IAM",
        description=(
            "Sensitive earth-observation imagery, model weights, or customer data exposed "
            "due to missing encryption at rest or overly permissive IAM."
        ),
        related_controls=["ICAB-DAT-02", "ICAB-IAM-01", "ICAB-IAM-02"],
        inherent_likelihood=3,
        inherent_impact=5,
    ),
    RiskScenario(
        risk_id="RSK-05",
        title="Opaque Third-Party AI Components & Missing AI-BOM Traceability",
        domain="Supply Chain Assurance",
        description=(
            "Vulnerable open-source ML frameworks, unvetted pre-trained weights, or "
            "undocumented external APIs introduce supply chain compromise."
        ),
        related_controls=[
            "ICAB-ENG-02",
            "ICAB-SUP-01",
            "AIMS-SUP-01",
            "AIMS-SUP-02",
            "NIST-GOV-6.1",
            "NIST-MAN-3.1",
        ],
        inherent_likelihood=4,
        inherent_impact=4,
    ),
    RiskScenario(
        risk_id="RSK-06",
        title="Insufficient Inference Logging & Forensic Blind Spots",
        domain="Auditability & Incident Response",
        description=(
            "Inability to reconstruct model version, input provenance, or operator overrides "
            "during a security or mission safety investigation."
        ),
        related_controls=["ICAB-MON-01", "ICAB-MON-03", "AIMS-MON-01", "AIMS-MON-03"],
        inherent_likelihood=3,
        inherent_impact=4,
    ),
    RiskScenario(
        risk_id="RSK-07",
        title="Undocumented Model Limitations & Operational Misuse",
        domain="Transparency & Governance",
        description=(
            "Operators deploy models outside validated operational envelopes or without "
            "awareness of subgroup error disparities."
        ),
        related_controls=["AIMS-TRN-01", "NIST-MAP-1.1", "NIST-MAP-2.3", "NIST-MEA-2.11"],
        inherent_likelihood=3,
        inherent_impact=4,
    ),
    RiskScenario(
        risk_id="RSK-08",
        title="Unclear AI Risk Accountability & Unapproved Residual Risk",
        domain="Governance & Risk Management",
        description=(
            "Lack of clear release authority and executive residual risk sign-off leads to "
            "unmonitored exposure across supplier delivery."
        ),
        related_controls=[
            "ICAB-GOV-02",
            "ICAB-RSK-01",
            "ICAB-RSK-02",
            "AIMS-GOV-02",
            "NIST-GOV-2.1",
            "NIST-MAN-1.3",
        ],
        inherent_likelihood=3,
        inherent_impact=4,
    ),
)

MAX_MITIGATION_FACTOR = 0.75


def classify_risk_level(score: float) -> Severity:
    """Map an ISO 31000 risk score (1..25) to standardized severity tiers."""
    if score >= 16.0:
        return Severity.CRITICAL
    if score >= 10.0:
        return Severity.HIGH
    if score >= 5.0:
        return Severity.MEDIUM
    return Severity.LOW


def compute_control_effectiveness(
    related_controls: list[str],
    effective_states: dict[str, EffectiveControlState],
) -> float:
    """Compute normalized mitigation effectiveness [0.0..1.0] across linked controls."""
    assessed = [
        effective_states[cid]
        for cid in related_controls
        if cid in effective_states
        and effective_states[cid].effective_status != ImplementationStatus.NOT_APPLICABLE
    ]
    if not assessed:
        return 0.0

    scores: list[float] = []
    for state in assessed:
        if state.effective_status == ImplementationStatus.IMPLEMENTED:
            base = 1.0
        elif state.effective_status == ImplementationStatus.PARTIALLY_IMPLEMENTED:
            base = 0.5
        else:
            base = 0.0

        maturity_factor = 0.5 + 0.5 * (state.maturity_level / 5.0)
        score = base * maturity_factor
        if state.downgraded_by_evidence:
            score *= 0.75
        scores.append(score)

    mean_score = sum(scores) / len(scores)
    return round(min(max(mean_score, 0.0), 1.0), 3)


def evaluate_risk_scenario(
    scenario: RiskScenario,
    effective_states: dict[str, EffectiveControlState],
) -> RiskItem:
    """Evaluate inherent vs residual risk for a single ISO 31000 scenario."""
    inherent_score = scenario.inherent_likelihood * scenario.inherent_impact
    effectiveness = compute_control_effectiveness(scenario.related_controls, effective_states)
    residual_score = round(
        inherent_score * (1.0 - MAX_MITIGATION_FACTOR * effectiveness),
        2,
    )
    return RiskItem(
        risk_id=scenario.risk_id,
        title=scenario.title,
        domain=scenario.domain,
        related_controls=scenario.related_controls,
        inherent_likelihood=scenario.inherent_likelihood,
        inherent_impact=scenario.inherent_impact,
        inherent_score=inherent_score,
        control_effectiveness=effectiveness,
        residual_score=residual_score,
        risk_level=classify_risk_level(residual_score),
    )


def build_risk_register(
    effective_states: dict[str, EffectiveControlState],
    scenarios: tuple[RiskScenario, ...] = DEFAULT_RISK_SCENARIOS,
) -> list[RiskItem]:
    """Evaluate all risk scenarios and return a residual-risk-prioritized register."""
    items = [evaluate_risk_scenario(scenario, effective_states) for scenario in scenarios]
    items.sort(key=lambda item: (-item.residual_score, -item.inherent_score, item.risk_id))
    return items
