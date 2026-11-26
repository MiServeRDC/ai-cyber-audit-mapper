"""Validation tests for built-in YAML frameworks and crosswalk referential integrity."""

from pathlib import Path

import yaml

from audit_mapper.models import (
    CrosswalkDocument,
    FrameworkDocument,
    FrameworkId,
)

FRAMEWORKS_DIR = Path(__file__).resolve().parent.parent / "frameworks"


def test_builtin_framework_yamls_validate_against_schema() -> None:
    """Verify all three framework YAML files load and satisfy FrameworkDocument schema."""
    expected_counts = {
        "baseline_icab.yaml": (FrameworkId.ICAB, 20),
        "iso_42001.yaml": (FrameworkId.ISO_42001, 16),
        "nist_ai_rmf.yaml": (FrameworkId.NIST_AI_RMF, 16),
    }

    for filename, (expected_fw, expected_len) in expected_counts.items():
        path = FRAMEWORKS_DIR / filename
        assert path.exists(), f"Missing framework dataset: {path}"
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        doc = FrameworkDocument.model_validate(raw)
        assert doc.framework == expected_fw
        assert len(doc.controls) == expected_len
        if expected_fw == FrameworkId.ICAB:
            assert all(not ctrl.ai_specific for ctrl in doc.controls)
        else:
            assert all(ctrl.ai_specific for ctrl in doc.controls)


def test_builtin_crosswalk_referential_integrity_and_ai_coverage() -> None:
    """Ensure every crosswalk reference resolves and every AI control is accounted for."""
    all_controls: dict[str, FrameworkId] = {}
    for filename in ("baseline_icab.yaml", "iso_42001.yaml", "nist_ai_rmf.yaml"):
        raw = yaml.safe_load((FRAMEWORKS_DIR / filename).read_text(encoding="utf-8"))
        doc = FrameworkDocument.model_validate(raw)
        for ctrl in doc.controls:
            all_controls[ctrl.id] = doc.framework

    cw_path = FRAMEWORKS_DIR / "crosswalk_mappings.yaml"
    cw_raw = yaml.safe_load(cw_path.read_text(encoding="utf-8"))
    crosswalk = CrosswalkDocument.model_validate(cw_raw)

    assert len(crosswalk.mappings) >= 32

    mapped_from_icab: set[str] = set()
    for mapping in crosswalk.mappings:
        if mapping.source_control_id is not None:
            assert mapping.source_control_id in all_controls, (
                f"Unknown source_control_id: {mapping.source_control_id}"
            )
        assert mapping.target_control_id in all_controls, (
            f"Unknown target_control_id: {mapping.target_control_id}"
        )
        if (
            mapping.source_control_id is None
            or all_controls[mapping.source_control_id] == FrameworkId.ICAB
        ):
            mapped_from_icab.add(mapping.target_control_id)

    ai_control_ids = {
        cid
        for cid, fw in all_controls.items()
        if fw in (FrameworkId.ISO_42001, FrameworkId.NIST_AI_RMF)
    }
    assert ai_control_ids <= mapped_from_icab, (
        f"Unmapped AI controls: {ai_control_ids - mapped_from_icab}"
    )
