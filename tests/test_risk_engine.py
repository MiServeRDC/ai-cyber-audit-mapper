"""Unit tests for the ISO 31000 risk assessment and register engine."""

from audit_mapper.analyzer import EffectiveControlState
from audit_mapper.loader import load_frameworks
from audit_mapper.models import ImplementationStatus, RiskScenario, Severity
from audit_mapper.risk_engine import (
    DEFAULT_RISK_SCENARIOS,
    build_risk_register,
    classify_risk_level,
    evaluate_risk_scenario,
)


def test_default_risk_scenarios_reference_valid_controls() -> None:
    """Verify every control ID referenced in default scenarios exists in built-in frameworks."""
    registry = load_frameworks()
    for scenario in DEFAULT_RISK_SCENARIOS:
        for cid in scenario.related_controls:
            assert cid in registry.controls_by_id, (
                f"Risk scenario '{scenario.risk_id}' references unknown control '{cid}'"
            )


def test_classify_risk_level_thresholds() -> None:
    """Verify ISO 31000 severity thresholds."""
    assert classify_risk_level(20.0) == Severity.CRITICAL
    assert classify_risk_level(16.0) == Severity.CRITICAL
    assert classify_risk_level(12.5) == Severity.HIGH
    assert classify_risk_level(10.0) == Severity.HIGH
    assert classify_risk_level(6.0) == Severity.MEDIUM
    assert classify_risk_level(5.0) == Severity.MEDIUM
    assert classify_risk_level(4.99) == Severity.LOW


def test_evaluate_risk_scenario_mitigation_and_unmitigated_floor() -> None:
    """Verify residual risk reflects control effectiveness and never drops below 25% inherent."""
    registry = load_frameworks()
    scenario = RiskScenario(
        risk_id="RSK-TEST",
        title="Encryption Exposure",
        domain="Data Protection",
        description="Test scenario",
        related_controls=["ICAB-DAT-02"],
        inherent_likelihood=4,
        inherent_impact=5,
    )

    # Unassessed -> effectiveness 0 -> residual == inherent (20.0)
    unassessed = evaluate_risk_scenario(scenario, {})
    assert unassessed.inherent_score == 20
    assert unassessed.control_effectiveness == 0.0
    assert unassessed.residual_score == 20.0
    assert unassessed.risk_level == Severity.CRITICAL

    # Fully implemented maturity 5 -> effectiveness 1.0 -> residual == 20 * 0.25 == 5.0
    strong_state = {
        "ICAB-DAT-02": EffectiveControlState(
            control=registry.get_control("ICAB-DAT-02"),
            declared_status=ImplementationStatus.IMPLEMENTED,
            effective_status=ImplementationStatus.IMPLEMENTED,
            maturity_level=5,
            downgraded_by_evidence=False,
            reason="Verified.",
        )
    }
    mitigated = evaluate_risk_scenario(scenario, strong_state)
    assert mitigated.control_effectiveness == 1.0
    assert mitigated.residual_score == 5.0
    assert mitigated.risk_level == Severity.MEDIUM


def test_build_risk_register_orders_by_descending_residual_risk() -> None:
    """Verify risk register sorts highest residual risk first."""
    registry = load_frameworks()
    states = {
        "ICAB-DAT-02": EffectiveControlState(
            control=registry.get_control("ICAB-DAT-02"),
            declared_status=ImplementationStatus.IMPLEMENTED,
            effective_status=ImplementationStatus.IMPLEMENTED,
            maturity_level=5,
            downgraded_by_evidence=False,
            reason="Verified.",
        ),
        "AIMS-HUM-01": EffectiveControlState(
            control=registry.get_control("AIMS-HUM-01"),
            declared_status=ImplementationStatus.NOT_IMPLEMENTED,
            effective_status=ImplementationStatus.NOT_IMPLEMENTED,
            maturity_level=0,
            downgraded_by_evidence=False,
            reason="Missing.",
        ),
    }

    register = build_risk_register(states)
    assert len(register) == len(DEFAULT_RISK_SCENARIOS)
    scores = [item.residual_score for item in register]
    assert scores == sorted(scores, reverse=True)
    # RSK-02 (inherent 20, control not implemented -> residual 20) must outrank RSK-04 (mitigated)
    by_id = {item.risk_id: item for item in register}
    assert by_id["RSK-02"].residual_score > by_id["RSK-04"].residual_score
