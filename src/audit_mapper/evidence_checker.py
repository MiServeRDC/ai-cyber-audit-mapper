"""Automated technical evidence verification with SHA-256 audit trail hashing."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import yaml

from audit_mapper.models import CheckStatus, EvidenceCheckResult

MIN_LOG_RETENTION_DAYS = 180

MODEL_CARD_REQUIRED_FIELDS: tuple[str, ...] = (
    "model_id",
    "version",
    "intended_use",
    "known_limitations",
    "human_oversight_protocol",
    "evaluation_metrics",
)


def compute_sha256(path: Path) -> str:
    """Compute SHA-256 hex digest of a file for audit trail integrity."""
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(8192), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_artifact_mapping(
    path: Path,
    *,
    is_json: bool = False,
) -> tuple[dict[str, Any] | None, str | None, str | None]:
    """Load a YAML/JSON artifact mapping alongside its SHA-256 digest."""
    if not path.is_file():
        return None, None, f"Required artifact not found: {path.name}"

    sha = compute_sha256(path)
    raw_text = path.read_text(encoding="utf-8")
    try:
        parsed = json.loads(raw_text) if is_json else yaml.safe_load(raw_text)
    except (json.JSONDecodeError, yaml.YAMLError) as exc:
        return None, sha, f"Failed to parse {path.name}: {exc}"

    if not isinstance(parsed, dict):
        return None, sha, f"Expected mapping object at root of {path.name}"
    return parsed, sha, None


def _is_non_empty(value: Any) -> bool:
    """Return True if value is present and non-empty."""
    if value is None:
        return False
    if isinstance(value, (str, list, dict, set, tuple)):
        return len(value) > 0
    return True


def check_model_card(artifacts_dir: Path) -> EvidenceCheckResult:
    """EV-01: Verify Model Card completeness for AI transparency and context mapping."""
    path = artifacts_dir / "model_card.yaml"
    data, sha, err = _load_artifact_mapping(path)
    control_ids = ["AIMS-TRN-01", "NIST-MAP-1.1", "NIST-MAP-2.3"]

    if err is not None or data is None:
        status = CheckStatus.MISSING if sha is None else CheckStatus.FAIL
        return EvidenceCheckResult(
            check_id="EV-01",
            name="Model Card Completeness",
            control_ids=control_ids,
            artifact_path=str(path),
            status=status,
            details=err or "Invalid model card.",
            sha256=sha,
        )

    missing_fields = [f for f in MODEL_CARD_REQUIRED_FIELDS if not _is_non_empty(data.get(f))]
    if missing_fields:
        return EvidenceCheckResult(
            check_id="EV-01",
            name="Model Card Completeness",
            control_ids=control_ids,
            artifact_path=str(path),
            status=CheckStatus.FAIL,
            details=f"Model card missing required fields: {', '.join(missing_fields)}.",
            sha256=sha,
        )

    return EvidenceCheckResult(
        check_id="EV-01",
        name="Model Card Completeness",
        control_ids=control_ids,
        artifact_path=str(path),
        status=CheckStatus.PASS,
        details=(
            f"Verified model_card.yaml for model '{data['model_id']}' "
            f"(v{data['version']}) with all required transparency fields."
        ),
        sha256=sha,
    )


def check_ai_bom(artifacts_dir: Path) -> EvidenceCheckResult:
    """EV-02: Verify AI Bill of Materials provenance, licensing, and SHA-256 digests."""
    path = artifacts_dir / "ai_bom.json"
    data, sha, err = _load_artifact_mapping(path, is_json=True)
    control_ids = ["ICAB-ENG-02", "AIMS-SUP-02", "NIST-MAN-3.1"]

    if err is not None or data is None:
        status = CheckStatus.MISSING if sha is None else CheckStatus.FAIL
        return EvidenceCheckResult(
            check_id="EV-02",
            name="AI-BOM Provenance & Hashing",
            control_ids=control_ids,
            artifact_path=str(path),
            status=status,
            details=err or "Invalid AI-BOM.",
            sha256=sha,
        )

    failures: list[str] = []
    warnings: list[str] = []

    models = data.get("model_artifacts")
    datasets = data.get("datasets")
    deps = data.get("dependencies")

    if not isinstance(models, list) or not models:
        failures.append("missing model_artifacts entries")
    else:
        for idx, item in enumerate(models):
            if not isinstance(item, dict) or not _is_non_empty(item.get("sha256")):
                failures.append(f"model_artifacts[{idx}] missing sha256 digest")

    if not isinstance(datasets, list) or not datasets:
        failures.append("missing datasets entries")
    else:
        for idx, ds in enumerate(datasets):
            if not isinstance(ds, dict):
                failures.append(f"datasets[{idx}] must be an object")
                continue
            if not _is_non_empty(ds.get("source")) or not _is_non_empty(ds.get("sha256")):
                failures.append(f"datasets[{idx}] missing source or sha256 digest")
            if not _is_non_empty(ds.get("license")):
                warnings.append(f"datasets[{idx}] missing license declaration")

    if not isinstance(deps, list) or not deps:
        warnings.append("dependencies list is empty")

    if failures:
        return EvidenceCheckResult(
            check_id="EV-02",
            name="AI-BOM Provenance & Hashing",
            control_ids=control_ids,
            artifact_path=str(path),
            status=CheckStatus.FAIL,
            details=f"AI-BOM verification failed: {'; '.join(failures)}.",
            sha256=sha,
        )

    if warnings:
        return EvidenceCheckResult(
            check_id="EV-02",
            name="AI-BOM Provenance & Hashing",
            control_ids=control_ids,
            artifact_path=str(path),
            status=CheckStatus.WARN,
            details=f"AI-BOM hashes present with warnings: {'; '.join(warnings)}.",
            sha256=sha,
        )

    return EvidenceCheckResult(
        check_id="EV-02",
        name="AI-BOM Provenance & Hashing",
        control_ids=control_ids,
        artifact_path=str(path),
        status=CheckStatus.PASS,
        details=(
            f"Verified AI-BOM with {len(models)} model artifact(s) and "
            f"{len(datasets)} dataset(s) with cryptographic hashes."
        ),
        sha256=sha,
    )


def check_pipeline_config(artifacts_dir: Path) -> list[EvidenceCheckResult]:
    """EV-03A/B/C: Verify encryption, audit logging retention, drift, and human gate."""
    path = artifacts_dir / "pipeline_config.yaml"
    data, sha, err = _load_artifact_mapping(path)

    specs: list[tuple[str, str, list[str]]] = [
        ("EV-03A", "Pipeline Cryptography (At-Rest & TLS)", ["ICAB-DAT-02"]),
        (
            "EV-03B",
            "Inference Audit Logging & Retention",
            ["ICAB-MON-01", "AIMS-MON-01"],
        ),
        (
            "EV-03C",
            "Drift Monitoring & Human Approval Gate",
            ["AIMS-HUM-01", "AIMS-MON-02", "NIST-MAN-2.2", "NIST-MAN-4.1"],
        ),
    ]

    if err is not None or data is None:
        status = CheckStatus.MISSING if sha is None else CheckStatus.FAIL
        return [
            EvidenceCheckResult(
                check_id=check_id,
                name=name,
                control_ids=cids,
                artifact_path=str(path),
                status=status,
                details=err or "Invalid pipeline configuration.",
                sha256=sha,
            )
            for check_id, name, cids in specs
        ]

    # EV-03A: Cryptography
    enc_rest = data.get("encryption_at_rest") is True
    tls_on = data.get("tls_enabled") is True
    crypto_issues: list[str] = []
    if not enc_rest:
        crypto_issues.append("encryption_at_rest is not true")
    if not tls_on:
        crypto_issues.append("tls_enabled is not true")
    ev_03a = EvidenceCheckResult(
        check_id=specs[0][0],
        name=specs[0][1],
        control_ids=specs[0][2],
        artifact_path=str(path),
        status=CheckStatus.PASS if not crypto_issues else CheckStatus.FAIL,
        details=(
            "Verified encryption_at_rest=true and tls_enabled=true."
            if not crypto_issues
            else f"Cryptographic misconfiguration: {'; '.join(crypto_issues)}."
        ),
        sha256=sha,
    )

    # EV-03B: Logging & retention
    logging_cfg = data.get("audit_logging") if isinstance(data.get("audit_logging"), dict) else {}
    log_enabled = logging_cfg.get("enabled") is True
    retention = logging_cfg.get("retention_days")
    retention_ok = isinstance(retention, int) and retention >= MIN_LOG_RETENTION_DAYS
    log_issues: list[str] = []
    if not log_enabled:
        log_issues.append("audit_logging.enabled is not true")
    if not retention_ok:
        log_issues.append(
            f"audit_logging.retention_days ({retention}) is below {MIN_LOG_RETENTION_DAYS} days"
        )
    ev_03b = EvidenceCheckResult(
        check_id=specs[1][0],
        name=specs[1][1],
        control_ids=specs[1][2],
        artifact_path=str(path),
        status=CheckStatus.PASS if not log_issues else CheckStatus.FAIL,
        details=(
            f"Verified audit logging enabled with {retention}-day retention."
            if not log_issues
            else f"Audit logging deficiency: {'; '.join(log_issues)}."
        ),
        sha256=sha,
    )

    # EV-03C: Drift monitoring & human-in-the-loop gate
    drift_cfg = (
        data.get("drift_monitoring") if isinstance(data.get("drift_monitoring"), dict) else {}
    )
    drift_enabled = drift_cfg.get("enabled") is True
    human_gate = data.get("human_approval_required") is True
    ai_ops_issues: list[str] = []
    if not drift_enabled:
        ai_ops_issues.append("drift_monitoring.enabled is not true")
    if not human_gate:
        ai_ops_issues.append("human_approval_required is not true")
    ev_03c = EvidenceCheckResult(
        check_id=specs[2][0],
        name=specs[2][1],
        control_ids=specs[2][2],
        artifact_path=str(path),
        status=CheckStatus.PASS if not ai_ops_issues else CheckStatus.FAIL,
        details=(
            "Verified drift_monitoring.enabled=true and human_approval_required=true."
            if not ai_ops_issues
            else f"AI operational control gap: {'; '.join(ai_ops_issues)}."
        ),
        sha256=sha,
    )

    return [ev_03a, ev_03b, ev_03c]


def run_evidence_checks(artifacts_dir: Path | None) -> list[EvidenceCheckResult]:
    """Execute all deterministic technical evidence checks against a supplier artifact directory."""
    if artifacts_dir is None:
        return []
    return [
        check_model_card(artifacts_dir),
        check_ai_bom(artifacts_dir),
        *check_pipeline_config(artifacts_dir),
    ]
