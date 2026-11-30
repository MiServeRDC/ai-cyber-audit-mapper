"""CLI tests using Typer's CliRunner across validate, crosswalk, and audit commands."""

from pathlib import Path

from typer.testing import CliRunner

from audit_mapper.cli import app

runner = CliRunner()
CASE_STUDY_DIR = Path(__file__).resolve().parent.parent / "examples" / "helios_eo_analytics"


def test_cli_validate_command() -> None:
    """Verify `audit-mapper validate` succeeds on built-in datasets."""
    result = runner.invoke(app, ["validate"])
    assert result.exit_code == 0
    assert "52 controls" in result.output
    assert "37 crosswalk mappings" in result.output


def test_cli_crosswalk_command_and_target_filter() -> None:
    """Verify `audit-mapper crosswalk` renders coverage and net-new AI gaps."""
    result = runner.invoke(app, ["crosswalk", "--target", "ISO_42001"])
    assert result.exit_code == 0
    assert "ISO_42001" in result.output
    assert "AIMS-RSK-02" in result.output
    assert "NIST-MAP-1.1" not in result.output

    bad_result = runner.invoke(app, ["crosswalk", "--target", "ICAB"])
    assert bad_result.exit_code == 1


def test_cli_audit_command_generates_reports(tmp_path: Path) -> None:
    """Verify `audit-mapper audit` runs HEOA case study and writes MD/HTML reports."""
    out_dir = tmp_path / "reports"
    result = runner.invoke(
        app,
        [
            "audit",
            "--assessment",
            str(CASE_STUDY_DIR / "assessment_input.yaml"),
            "--artifacts",
            str(CASE_STUDY_DIR / "artifacts"),
            "--out-dir",
            str(out_dir),
            "--prefix",
            "heoa",
        ],
    )
    assert result.exit_code == 0
    assert "Unsatisfactory" in result.output
    assert (out_dir / "heoa.md").is_file()
    assert (out_dir / "heoa.html").is_file()


def test_cli_audit_missing_file_returns_nonzero(tmp_path: Path) -> None:
    """Verify missing assessment input exits cleanly with status code 1."""
    result = runner.invoke(
        app,
        ["audit", "--assessment", str(tmp_path / "does_not_exist.yaml")],
    )
    assert result.exit_code == 1
