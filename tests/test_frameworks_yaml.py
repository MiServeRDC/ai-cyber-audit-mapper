"""Validation tests for the built-in YAML framework control datasets."""

from pathlib import Path

import yaml

from audit_mapper.models import FrameworkDocument, FrameworkId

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
