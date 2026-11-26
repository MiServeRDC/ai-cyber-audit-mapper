"""Unit and integration tests for framework, crosswalk, and assessment loaders."""

from pathlib import Path

import pytest

from audit_mapper.loader import (
    AuditDataError,
    load_assessment,
    load_crosswalk,
    load_frameworks,
)
from audit_mapper.models import FrameworkId


def test_load_builtin_frameworks_and_crosswalk() -> None:
    """Verify built-in frameworks and crosswalk load cleanly with full index."""
    registry = load_frameworks()
    assert len(registry.controls_for(FrameworkId.ICAB)) == 20
    assert len(registry.controls_for(FrameworkId.ISO_42001)) == 16
    assert len(registry.controls_for(FrameworkId.NIST_AI_RMF)) == 16
    assert len(registry.all_controls()) == 52

    mappings = load_crosswalk(registry=registry)
    assert len(mappings) == 37
    assert registry.get_control("AIMS-RSK-02").ai_specific is True


def test_load_frameworks_missing_and_malformed(tmp_path: Path) -> None:
    """Reject missing files and malformed YAML documents."""
    with pytest.raises(AuditDataError, match="YAML file not found"):
        load_frameworks(tmp_path)

    (tmp_path / "baseline_icab.yaml").write_text(":::bad: [yaml", encoding="utf-8")
    with pytest.raises(AuditDataError, match="Malformed YAML"):
        load_frameworks(tmp_path)


def test_load_crosswalk_rejects_unknown_control_id(tmp_path: Path) -> None:
    """Reject crosswalk referencing a control ID absent from the registry."""
    registry = load_frameworks()
    bad_cw = tmp_path / "crosswalk.yaml"
    bad_cw.write_text(
        """
version: "1.0"
description: Invalid crosswalk test
mappings:
  - mapping_id: CW-BAD-01
    source_control_id: ICAB-GOV-01
    target_control_id: DOES-NOT-EXIST
    relation: extends
    coverage_weight: 0.5
    rationale: Testing missing target ID detection.
    integration_guidance: Should raise AuditDataError.
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(AuditDataError, match="unknown target_control_id 'DOES-NOT-EXIST'"):
        load_crosswalk(bad_cw, registry=registry)


def test_load_assessment_valid_and_unknown_control(tmp_path: Path) -> None:
    """Load valid assessment YAML and reject unknown control IDs."""
    registry = load_frameworks()
    valid_path = tmp_path / "assessment.yaml"
    valid_path.write_text(
        """
metadata:
  audit_id: AUD-TEST-01
  audit_date: "2026-11-26"
  auditor: Test Auditor
  supplier_name: Orbital Systems
  system_name: Vision Classifier
  scope: Pilot audit scope
responses:
  - control_id: ICAB-GOV-01
    status: implemented
    maturity_level: 4
    supplier_statement: Policy approved annually.
    evidence_refs:
      - policy.pdf
""".strip(),
        encoding="utf-8",
    )
    assessment = load_assessment(valid_path, registry)
    assert assessment.metadata.supplier_name == "Orbital Systems"
    assert len(assessment.responses) == 1

    bad_path = tmp_path / "bad_assessment.yaml"
    bad_path.write_text(
        """
metadata:
  audit_id: AUD-TEST-02
  audit_date: "2026-11-26"
  auditor: Test Auditor
  supplier_name: Orbital Systems
  system_name: Vision Classifier
  scope: Pilot audit scope
responses:
  - control_id: UNKNOWN-99
    status: not_implemented
    maturity_level: 0
""".strip(),
        encoding="utf-8",
    )
    with pytest.raises(AuditDataError, match="unknown control IDs: UNKNOWN-99"):
        load_assessment(bad_path, registry)
