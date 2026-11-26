"""Smoke tests for package setup and metadata."""

import audit_mapper


def test_package_version() -> None:
    """Verify the package exposes a semantic version string."""
    assert audit_mapper.__version__ == "0.1.0"
