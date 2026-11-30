"""Command-line interface for AI & Cyber Internal Audit framework mapping and reporting."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from audit_mapper.analyzer import compute_crosswalk_coverage
from audit_mapper.loader import (
    AuditDataError,
    default_frameworks_dir,
    load_assessment,
    load_crosswalk,
    load_frameworks,
)
from audit_mapper.models import CheckStatus, FrameworkId, MappingRelation, Severity
from audit_mapper.report_generator import build_audit_report_data, export_reports

app = typer.Typer(
    name="audit-mapper",
    help="AI & Cyber Internal Audit Framework Mapper and Gap Analyzer.",
    no_args_is_help=True,
)
console = Console()
err_console = Console(stderr=True)


def _severity_style(severity: Severity) -> str:
    return {
        Severity.CRITICAL: "bold red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "green",
    }[severity]


def _check_style(status: CheckStatus) -> str:
    return {
        CheckStatus.PASS: "green",
        CheckStatus.WARN: "yellow",
        CheckStatus.MISSING: "red",
        CheckStatus.FAIL: "bold red",
    }[status]


@app.command()
def validate(
    frameworks_dir: Annotated[
        Path | None,
        typer.Option("--frameworks-dir", help="Directory containing framework YAML files."),
    ] = None,
    crosswalk_path: Annotated[
        Path | None,
        typer.Option("--crosswalk", help="Path to crosswalk_mappings.yaml."),
    ] = None,
) -> None:
    """Validate framework YAML schemas and crosswalk referential integrity."""
    try:
        registry = load_frameworks(frameworks_dir)
        cw_file = crosswalk_path or (
            (frameworks_dir or default_frameworks_dir()) / "crosswalk_mappings.yaml"
        )
        mappings = load_crosswalk(cw_file, registry=registry)
    except AuditDataError as exc:
        err_console.print(f"[bold red]Validation error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    table = Table(title="Validated Audit Frameworks")
    table.add_column("Framework ID", style="cyan", no_wrap=True)
    table.add_column("Name")
    table.add_column("Version", justify="center")
    table.add_column("Controls", justify="right")

    for fw_id, doc in registry.frameworks.items():
        table.add_row(fw_id.value, doc.name, doc.version, str(len(doc.controls)))

    console.print(table)
    console.print(
        f"[green]OK:[/green] Loaded {len(registry.all_controls())} controls and "
        f"{len(mappings)} crosswalk mappings with full referential integrity."
    )


@app.command()
def crosswalk(
    target: Annotated[
        FrameworkId | None,
        typer.Option("--target", help="Filter target AI framework (ISO_42001 or NIST_AI_RMF)."),
    ] = None,
    frameworks_dir: Annotated[
        Path | None,
        typer.Option("--frameworks-dir", help="Directory containing framework YAML files."),
    ] = None,
    crosswalk_path: Annotated[
        Path | None,
        typer.Option("--crosswalk", help="Path to crosswalk_mappings.yaml."),
    ] = None,
) -> None:
    """Display ICAB baseline integration coverage and net-new AI audit gaps."""
    if target == FrameworkId.ICAB:
        err_console.print(
            "[bold red]Invalid target:[/bold red] choose ISO_42001 or NIST_AI_RMF."
        )
        raise typer.Exit(code=1)

    try:
        registry = load_frameworks(frameworks_dir)
        cw_file = crosswalk_path or (
            (frameworks_dir or default_frameworks_dir()) / "crosswalk_mappings.yaml"
        )
        mappings = load_crosswalk(cw_file, registry=registry)
    except AuditDataError as exc:
        err_console.print(f"[bold red]Load error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    targets = (target,) if target else (FrameworkId.ISO_42001, FrameworkId.NIST_AI_RMF)
    summaries = compute_crosswalk_coverage(registry, mappings, target_frameworks=targets)

    cov_table = Table(title="Baseline ICAB Crosswalk Coverage")
    cov_table.add_column("Target Framework", style="cyan")
    cov_table.add_column("Total", justify="right")
    cov_table.add_column("Mapped", justify="right")
    cov_table.add_column("Equivalent", justify="right")
    cov_table.add_column("Extends", justify="right")
    cov_table.add_column("Supports", justify="right")
    cov_table.add_column("Net-New AI Gaps", justify="right", style="yellow")
    cov_table.add_column("Weighted Coverage", justify="right", style="bold")

    for s in summaries:
        cov_table.add_row(
            s.target_framework.value,
            str(s.total_target_controls),
            str(s.mapped_controls),
            str(s.equivalent_count),
            str(s.extends_count),
            str(s.supports_count),
            str(s.net_new_ai_gap_count),
            f"{s.coverage_percentage}%",
        )
    console.print(cov_table)

    target_set = set(targets)
    gap_table = Table(title="Net-New AI Controls Requiring Dedicated Audit Criteria")
    gap_table.add_column("Control ID", style="yellow", no_wrap=True)
    gap_table.add_column("Framework", no_wrap=True)
    gap_table.add_column("Domain")
    gap_table.add_column("Title")
    gap_table.add_column("Integration Guidance")

    for mapping in mappings:
        if mapping.relation != MappingRelation.NET_NEW_AI_GAP:
            continue
        ctrl = registry.get_control(mapping.target_control_id)
        if ctrl.framework not in target_set:
            continue
        gap_table.add_row(
            ctrl.id,
            ctrl.framework.value,
            ctrl.domain,
            ctrl.title,
            mapping.integration_guidance,
        )
    console.print(gap_table)


@app.command()
def audit(
    assessment_path: Annotated[
        Path,
        typer.Option("--assessment", "-a", help="Path to supplier assessment YAML file."),
    ],
    artifacts_dir: Annotated[
        Path | None,
        typer.Option(
            "--artifacts",
            "-e",
            help="Directory containing supplier technical artifacts.",
        ),
    ] = None,
    out_dir: Annotated[
        Path,
        typer.Option("--out-dir", "-o", help="Output directory for Markdown and HTML reports."),
    ] = Path("output"),
    prefix: Annotated[
        str,
        typer.Option("--prefix", help="Filename prefix for generated reports."),
    ] = "audit_report",
    frameworks_dir: Annotated[
        Path | None,
        typer.Option("--frameworks-dir", help="Directory containing framework YAML files."),
    ] = None,
    crosswalk_path: Annotated[
        Path | None,
        typer.Option("--crosswalk", help="Path to crosswalk_mappings.yaml."),
    ] = None,
) -> None:
    """Run gap analysis, technical evidence checks, ISO 31000 risk scoring, and report export."""
    try:
        registry = load_frameworks(frameworks_dir)
        cw_file = crosswalk_path or (
            (frameworks_dir or default_frameworks_dir()) / "crosswalk_mappings.yaml"
        )
        mappings = load_crosswalk(cw_file, registry=registry)
        assessment = load_assessment(assessment_path, registry)
    except AuditDataError as exc:
        err_console.print(f"[bold red]Audit input error:[/bold red] {exc}")
        raise typer.Exit(code=1) from exc

    report = build_audit_report_data(
        assessment=assessment,
        registry=registry,
        mappings=mappings,
        artifacts_dir=artifacts_dir,
    )
    md_path, html_path = export_reports(report, out_dir, prefix=prefix)

    console.print(
        Panel.fit(
            f"[bold]Supplier:[/bold] {report.metadata.supplier_name}\n"
            f"[bold]System:[/bold] {report.metadata.system_name}\n"
            f"[bold]Assurance Rating:[/bold] {report.overall_rating.value}\n"
            f"[bold]Compliance Rate:[/bold] {report.overall_compliance_rate}% | "
            f"[bold]Avg Maturity:[/bold] {report.overall_maturity}/5.0\n"
            f"[bold]Findings:[/bold] {len(report.findings)} | "
            f"[bold]Control Gaps:[/bold] {len(report.gaps)}",
            title=f"Audit Summary — {report.metadata.audit_id}",
        )
    )

    if report.evidence_checks:
        ev_table = Table(title="Technical Evidence Verification")
        ev_table.add_column("Check", no_wrap=True)
        ev_table.add_column("Name")
        ev_table.add_column("Status", no_wrap=True)
        ev_table.add_column("Details")
        for ev in report.evidence_checks:
            style = _check_style(ev.status)
            ev_table.add_row(
                ev.check_id,
                ev.name,
                f"[{style}]{ev.status.value.upper()}[/{style}]",
                ev.details,
            )
        console.print(ev_table)

    risk_table = Table(title="Top ISO 31000 Risks (Residual Score)")
    risk_table.add_column("Risk ID", no_wrap=True)
    risk_table.add_column("Scenario")
    risk_table.add_column("Inherent", justify="right")
    risk_table.add_column("Residual", justify="right")
    risk_table.add_column("Level", no_wrap=True)
    for item in report.risk_register[:5]:
        style = _severity_style(item.risk_level)
        risk_table.add_row(
            item.risk_id,
            item.title,
            str(item.inherent_score),
            str(item.residual_score),
            f"[{style}]{item.risk_level.value.upper()}[/{style}]",
        )
    console.print(risk_table)

    console.print(f"[green]Reports written:[/green] {md_path} , {html_path}")


if __name__ == "__main__":
    app()
