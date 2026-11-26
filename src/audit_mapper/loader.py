"""YAML loaders and referential integrity validators for frameworks, crosswalks, and audits."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from audit_mapper.models import (
    AuditAssessment,
    Control,
    CrosswalkDocument,
    CrosswalkMapping,
    FrameworkDocument,
    FrameworkId,
)

FRAMEWORK_FILES: tuple[str, ...] = (
    "baseline_icab.yaml",
    "iso_42001.yaml",
    "nist_ai_rmf.yaml",
)


class AuditDataError(ValueError):
    """Raised when framework, crosswalk, or assessment input files are invalid."""


@dataclass(frozen=True)
class FrameworkRegistry:
    """In-memory index of loaded control frameworks and controls by ID."""

    frameworks: dict[FrameworkId, FrameworkDocument]
    controls_by_id: dict[str, Control]

    def get_control(self, control_id: str) -> Control:
        """Return a Control by ID or raise AuditDataError if unknown."""
        try:
            return self.controls_by_id[control_id]
        except KeyError as exc:
            raise AuditDataError(f"Unknown control ID '{control_id}'") from exc

    def controls_for(self, framework: FrameworkId) -> list[Control]:
        """Return all controls belonging to the specified framework."""
        doc = self.frameworks.get(framework)
        return list(doc.controls) if doc else []

    def all_controls(self) -> list[Control]:
        """Return all loaded controls across all frameworks."""
        return list(self.controls_by_id.values())


def default_frameworks_dir() -> Path:
    """Return the default frameworks directory relative to the package root."""
    return Path(__file__).resolve().parent.parent.parent / "frameworks"


def _load_yaml_mapping(path: Path) -> dict[str, Any]:
    """Read a YAML file and ensure its top-level value is a dictionary."""
    if not path.is_file():
        raise AuditDataError(f"YAML file not found: {path}")
    try:
        content = path.read_text(encoding="utf-8")
        parsed = yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise AuditDataError(f"Malformed YAML in {path}: {exc}") from exc
    if not isinstance(parsed, dict):
        raise AuditDataError(f"Expected top-level YAML mapping in {path}")
    return parsed


def load_frameworks(frameworks_dir: Path | None = None) -> FrameworkRegistry:
    """Load and validate all framework YAML files into a FrameworkRegistry."""
    base_dir = frameworks_dir or default_frameworks_dir()
    frameworks: dict[FrameworkId, FrameworkDocument] = {}
    controls_by_id: dict[str, Control] = {}

    for filename in FRAMEWORK_FILES:
        file_path = base_dir / filename
        raw = _load_yaml_mapping(file_path)
        try:
            doc = FrameworkDocument.model_validate(raw)
        except ValidationError as exc:
            raise AuditDataError(f"Invalid framework schema in {file_path}: {exc}") from exc

        if doc.framework in frameworks:
            raise AuditDataError(f"Duplicate framework definition for '{doc.framework}'")
        frameworks[doc.framework] = doc

        for control in doc.controls:
            if control.id in controls_by_id:
                raise AuditDataError(
                    f"Control ID '{control.id}' defined in multiple frameworks"
                )
            controls_by_id[control.id] = control

    return FrameworkRegistry(frameworks=frameworks, controls_by_id=controls_by_id)


def load_crosswalk(
    path: Path | None = None,
    registry: FrameworkRegistry | None = None,
) -> list[CrosswalkMapping]:
    """Load crosswalk mappings and validate every referenced control ID against registry."""
    cw_path = path or (default_frameworks_dir() / "crosswalk_mappings.yaml")
    reg = registry or load_frameworks(cw_path.parent)

    raw = _load_yaml_mapping(cw_path)
    try:
        doc = CrosswalkDocument.model_validate(raw)
    except ValidationError as exc:
        raise AuditDataError(f"Invalid crosswalk schema in {cw_path}: {exc}") from exc

    for mapping in doc.mappings:
        if (
            mapping.source_control_id is not None
            and mapping.source_control_id not in reg.controls_by_id
        ):
            raise AuditDataError(
                f"Mapping '{mapping.mapping_id}' references unknown source_control_id "
                f"'{mapping.source_control_id}'"
            )
        if mapping.target_control_id not in reg.controls_by_id:
            raise AuditDataError(
                f"Mapping '{mapping.mapping_id}' references unknown target_control_id "
                f"'{mapping.target_control_id}'"
            )

    return doc.mappings


def load_assessment(path: Path, registry: FrameworkRegistry) -> AuditAssessment:
    """Load a supplier audit assessment YAML and verify all control IDs exist."""
    raw = _load_yaml_mapping(path)
    try:
        assessment = AuditAssessment.model_validate(raw)
    except ValidationError as exc:
        raise AuditDataError(f"Invalid assessment schema in {path}: {exc}") from exc

    unknown_ids = [
        resp.control_id
        for resp in assessment.responses
        if resp.control_id not in registry.controls_by_id
    ]
    if unknown_ids:
        raise AuditDataError(
            f"Assessment '{path}' references unknown control IDs: {', '.join(unknown_ids)}"
        )

    return assessment
