"""Unit tests for automated technical evidence verification and SHA-256 hashing."""

import json
from pathlib import Path

from audit_mapper.evidence_checker import compute_sha256, run_evidence_checks
from audit_mapper.models import CheckStatus


def _write_valid_artifacts(root: Path) -> None:
    (root / "model_card.yaml").write_text(
        """
model_id: eo-fire-watch-v2
version: "2.1.0"
intended_use: Multi-spectral wildfire anomaly detection on Copernicus EO tiles.
known_limitations: Reduced recall under dense cloud cover (>70%).
human_oversight_protocol: Analyst confirmation required before alerting.
evaluation_metrics:
  f1_score: 0.91
  false_negative_rate: 0.04
""".strip(),
        encoding="utf-8",
    )
    (root / "ai_bom.json").write_text(
        json.dumps(
            {
                "system_name": "EO Fire Watch",
                "model_artifacts": [{"name": "weights.onnx", "sha256": "a" * 64}],
                "datasets": [
                    {
                        "name": "sentinel2-labeled-v3",
                        "source": "Internal curated EO archive",
                        "license": "ESA-Restricted",
                        "sha256": "b" * 64,
                    }
                ],
                "dependencies": ["onnxruntime==1.19.0", "numpy==2.1.0"],
            }
        ),
        encoding="utf-8",
    )
    (root / "pipeline_config.yaml").write_text(
        """
encryption_at_rest: true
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


def test_evidence_checks_all_pass_with_sha256(tmp_path: Path) -> None:
    """Verify compliant artifacts pass all 5 checks and record accurate SHA-256 hashes."""
    _write_valid_artifacts(tmp_path)
    results = run_evidence_checks(tmp_path)

    assert len(results) == 5
    assert all(res.status == CheckStatus.PASS for res in results)
    by_id = {res.check_id: res for res in results}
    assert by_id["EV-01"].sha256 == compute_sha256(tmp_path / "model_card.yaml")
    assert by_id["EV-02"].sha256 == compute_sha256(tmp_path / "ai_bom.json")
    assert by_id["EV-03A"].sha256 == compute_sha256(tmp_path / "pipeline_config.yaml")


def test_evidence_checks_detect_missing_and_non_compliant_configs(tmp_path: Path) -> None:
    """Verify missing files and disabled security controls yield MISSING and FAIL."""
    # Missing model_card and ai_bom; pipeline_config with failures
    (tmp_path / "pipeline_config.yaml").write_text(
        """
encryption_at_rest: false
tls_enabled: true
human_approval_required: false
audit_logging:
  enabled: true
  retention_days: 30
drift_monitoring:
  enabled: false
""".strip(),
        encoding="utf-8",
    )
    results = run_evidence_checks(tmp_path)
    by_id = {res.check_id: res for res in results}

    assert by_id["EV-01"].status == CheckStatus.MISSING
    assert by_id["EV-01"].sha256 is None
    assert by_id["EV-02"].status == CheckStatus.MISSING
    assert by_id["EV-03A"].status == CheckStatus.FAIL
    assert "encryption_at_rest" in by_id["EV-03A"].details
    assert by_id["EV-03B"].status == CheckStatus.FAIL
    assert "below 180 days" in by_id["EV-03B"].details
    assert by_id["EV-03C"].status == CheckStatus.FAIL
    assert "drift_monitoring" in by_id["EV-03C"].details
    assert "human_approval_required" in by_id["EV-03C"].details


def test_evidence_checks_warn_on_missing_dataset_license(tmp_path: Path) -> None:
    """Verify AI-BOM with hashes but missing dataset license produces WARN."""
    _write_valid_artifacts(tmp_path)
    (tmp_path / "ai_bom.json").write_text(
        json.dumps(
            {
                "system_name": "EO Fire Watch",
                "model_artifacts": [{"name": "weights.onnx", "sha256": "a" * 64}],
                "datasets": [
                    {
                        "name": "sentinel2-labeled-v3",
                        "source": "Partner archive",
                        "sha256": "b" * 64,
                    }
                ],
                "dependencies": ["onnxruntime==1.19.0"],
            }
        ),
        encoding="utf-8",
    )
    results = run_evidence_checks(tmp_path)
    by_id = {res.check_id: res for res in results}
    assert by_id["EV-02"].status == CheckStatus.WARN
    assert "missing license" in by_id["EV-02"].details


def test_run_evidence_checks_none_returns_empty() -> None:
    """Verify None artifacts_dir skips technical checks cleanly."""
    assert run_evidence_checks(None) == []
