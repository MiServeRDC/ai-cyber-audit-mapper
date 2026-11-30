"""ISACA/IIA-style Markdown and HTML audit report generator."""

from __future__ import annotations

from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from audit_mapper.analyzer import analyze_audit
from audit_mapper.evidence_checker import run_evidence_checks
from audit_mapper.loader import FrameworkRegistry
from audit_mapper.models import (
    AuditAssessment,
    AuditReportData,
    CrosswalkMapping,
    EvidenceCheckResult,
    Severity,
)
from audit_mapper.risk_engine import build_risk_register

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"


def build_audit_report_data(
    assessment: AuditAssessment,
    registry: FrameworkRegistry,
    mappings: list[CrosswalkMapping],
    artifacts_dir: Path | None = None,
    evidence_checks: list[EvidenceCheckResult] | None = None,
) -> AuditReportData:
    """Run technical checks, gap analysis, and ISO 31000 risk evaluation into AuditReportData."""
    checks = evidence_checks if evidence_checks is not None else run_evidence_checks(artifacts_dir)
    analysis = analyze_audit(assessment, registry, mappings, checks)
    risk_register = build_risk_register(analysis.effective_states)

    return AuditReportData(
        metadata=assessment.metadata,
        overall_rating=analysis.overall_rating,
        overall_compliance_rate=analysis.overall_compliance_rate,
        overall_maturity=analysis.overall_maturity,
        domain_scores=analysis.domain_scores,
        crosswalk_summaries=analysis.crosswalk_summaries,
        gaps=analysis.gaps,
        evidence_checks=checks,
        findings=analysis.findings,
        risk_register=risk_register,
    )


def _template_context(report: AuditReportData) -> dict[str, object]:
    """Prepare shared template variables for Markdown and HTML rendering."""
    severity_counts = {
        sev.value: sum(1 for f in report.findings if f.severity == sev) for sev in Severity
    }
    roadmap = {
        "days_30": [f for f in report.findings if f.target_days <= 30],
        "days_60": [f for f in report.findings if 30 < f.target_days <= 60],
        "days_90": [f for f in report.findings if f.target_days > 60],
    }
    return {
        "report": report,
        "severity_counts": severity_counts,
        "roadmap": roadmap,
    }


def _render_template(template_name: str, report: AuditReportData, *, autoescape: bool) -> str:
    """Render a Jinja2 report template from the package templates directory."""
    env = Environment(
        loader=FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=autoescape,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    template = env.get_template(template_name)
    return template.render(**_template_context(report))


def render_markdown_report(report: AuditReportData) -> str:
    """Render an ISACA/IIA-style Markdown internal audit report."""
    return _render_template("audit_report.md.j2", report, autoescape=False)


def render_html_report(report: AuditReportData) -> str:
    """Render a self-contained printable HTML internal audit report."""
    return _render_template("audit_report.html.j2", report, autoescape=True)


def export_reports(
    report: AuditReportData,
    out_dir: Path,
    prefix: str = "audit_report",
) -> tuple[Path, Path]:
    """Write Markdown and HTML audit reports into out_dir and return their paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    md_path = out_dir / f"{prefix}.md"
    html_path = out_dir / f"{prefix}.html"
    md_path.write_text(render_markdown_report(report), encoding="utf-8")
    html_path.write_text(render_html_report(report), encoding="utf-8")
    return md_path, html_path
