"""Interactive Streamlit dashboard for AI & Cyber Internal Audit mapping and gap analysis."""

from __future__ import annotations

import tempfile
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st
import streamlit.components.v1 as components

from audit_mapper.loader import (
    AuditDataError,
    FrameworkRegistry,
    load_assessment,
    load_crosswalk,
    load_frameworks,
)
from audit_mapper.models import AuditReportData, CrosswalkMapping, FrameworkId
from audit_mapper.report_generator import (
    build_audit_report_data,
    render_html_report,
    render_markdown_report,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CASE_STUDY_DIR = REPO_ROOT / "examples" / "helios_eo_analytics"


@st.cache_resource
def get_framework_data() -> tuple[FrameworkRegistry, list[CrosswalkMapping]]:
    """Load and cache built-in frameworks and crosswalk mappings."""
    registry = load_frameworks()
    mappings = load_crosswalk(registry=registry)
    return registry, mappings


def build_crosswalk_dataframe(
    registry: FrameworkRegistry,
    mappings: list[CrosswalkMapping],
) -> pd.DataFrame:
    """Build a tabular view of all crosswalk mappings with control metadata."""
    rows: list[dict[str, object]] = []
    for m in mappings:
        target = registry.get_control(m.target_control_id)
        source = registry.get_control(m.source_control_id) if m.source_control_id else None
        rows.append(
            {
                "Mapping ID": m.mapping_id,
                "Source Framework": source.framework.value if source else "None (Gap)",
                "Source Control": m.source_control_id or "N/A",
                "Target Framework": target.framework.value,
                "Target Control": target.id,
                "Target Domain": target.domain,
                "Target Title": target.title,
                "Relation": m.relation.value,
                "Coverage Weight": m.coverage_weight,
                "Rationale": m.rationale,
                "Integration Guidance": m.integration_guidance,
            }
        )
    return pd.DataFrame(rows)


def build_risk_comparison_figure(report: AuditReportData) -> go.Figure:
    """Create a horizontal grouped bar chart comparing Inherent vs Residual ISO 31000 scores."""
    risks = list(reversed(report.risk_register))
    labels = [
        f"{r.risk_id}: {r.title[:38]}..." if len(r.title) > 38 else f"{r.risk_id}: {r.title}"
        for r in risks
    ]
    fig = go.Figure(
        data=[
            go.Bar(
                name="Inherent Risk (L×I)",
                y=labels,
                x=[r.inherent_score for r in risks],
                orientation="h",
                marker_color="#94a3b8",
            ),
            go.Bar(
                name="Residual Risk",
                y=labels,
                x=[r.residual_score for r in risks],
                orientation="h",
                marker_color="#0f4c81",
            ),
        ]
    )
    fig.update_layout(
        title="ISO 31000 Risk Profile: Inherent vs. Residual Risk (1–25)",
        barmode="group",
        xaxis_title="Risk Score",
        yaxis_title="",
        height=420,
        margin=dict(l=10, r=20, t=45, b=30),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, xanchor="right", x=1),
    )
    return fig


def build_iso31000_heatmap(report: AuditReportData) -> go.Figure:
    """Create a 5x5 Likelihood vs. Impact matrix showing evaluated risk positions."""
    grid = [[i * j for j in range(1, 6)] for i in range(1, 6)]
    fig = go.Figure(
        data=go.Heatmap(
            z=grid,
            x=[1, 2, 3, 4, 5],
            y=[1, 2, 3, 4, 5],
            colorscale=[
                [0.0, "#dcfce7"],
                [0.35, "#fef9c3"],
                [0.65, "#fed7aa"],
                [1.0, "#fecaca"],
            ],
            showscale=False,
            hoverinfo="skip",
        )
    )

    by_coord: dict[tuple[int, int], list[str]] = {}
    for r in report.risk_register:
        coord = (r.inherent_impact, r.inherent_likelihood)
        by_coord.setdefault(coord, []).append(f"{r.risk_id} (Res: {r.residual_score})")

    for (impact, likelihood), items in by_coord.items():
        fig.add_annotation(
            x=impact,
            y=likelihood,
            text="<br>".join(items),
            showarrow=False,
            font=dict(size=11, color="#0f172a"),
        )

    fig.update_layout(
        title="ISO 31000 Inherent Likelihood × Impact Matrix",
        xaxis_title="Impact (1–5)",
        yaxis_title="Likelihood (1–5)",
        xaxis=dict(dtick=1),
        yaxis=dict(dtick=1),
        height=420,
        margin=dict(l=20, r=20, t=45, b=40),
    )
    return fig


def render_app() -> None:
    """Render the complete Streamlit dashboard."""
    st.set_page_config(
        page_title="AI & Cyber Internal Audit Mapper",
        page_icon="🛡️",
        layout="wide",
    )

    st.title("AI & Cyber Internal Audit Framework Mapper")
    st.caption(
        "Integrating ISO/IEC 42001:2023 and NIST AI RMF 1.0 into Industrial Cyber Internal Audit "
        "Baselines with ISO 31000 Risk Scoring and SHA-256 Technical Evidence Verification."
    )

    registry, mappings = get_framework_data()

    with st.sidebar:
        st.header("Audit Engagement Input")
        input_mode = st.radio(
            "Select Assessment Source",
            options=[
                "Built-in Case Study: Helios EO Analytics (HEOA)",
                "Upload Custom Assessment YAML",
            ],
        )
        run_artifacts = st.checkbox(
            "Verify HEOA Technical Artifacts (EV-01..EV-03)",
            value=True,
            help="Toggle off to compare questionnaire-only results against verified evidence.",
        )

        uploaded_file = None
        if input_mode == "Upload Custom Assessment YAML":
            uploaded_file = st.file_uploader("Upload assessment YAML", type=["yaml", "yml"])

    assessment_path = CASE_STUDY_DIR / "assessment_input.yaml"
    artifacts_dir = (CASE_STUDY_DIR / "artifacts") if run_artifacts else None

    try:
        if uploaded_file is not None:
            with tempfile.NamedTemporaryFile(suffix=".yaml", delete=False) as tmp:
                tmp.write(uploaded_file.getvalue())
                tmp_path = Path(tmp.name)
            try:
                assessment = load_assessment(tmp_path, registry)
            finally:
                tmp_path.unlink(missing_ok=True)
            artifacts_dir = None
        else:
            assessment = load_assessment(assessment_path, registry)
    except AuditDataError as exc:
        st.error(f"Failed to load audit assessment: {exc}")
        st.stop()

    report = build_audit_report_data(
        assessment=assessment,
        registry=registry,
        mappings=mappings,
        artifacts_dir=artifacts_dir,
    )

    tab1, tab2, tab3, tab4 = st.tabs(
        [
            "1. Framework Crosswalk",
            "2. Supplier Audit & Evidence",
            "3. Risk Register & Findings",
            "4. Audit Report & Export",
        ]
    )

    with tab1:
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("ICAB Baseline Controls", len(registry.controls_for(FrameworkId.ICAB)))
        c2.metric("ISO/IEC 42001 Controls", len(registry.controls_for(FrameworkId.ISO_42001)))
        c3.metric("NIST AI RMF Subcategories", len(registry.controls_for(FrameworkId.NIST_AI_RMF)))
        c4.metric("Crosswalk Mappings", len(mappings))

        cov_rows = [
            {
                "Target Framework": s.target_framework.value,
                "Total Controls": s.total_target_controls,
                "Mapped from ICAB": s.mapped_controls,
                "Equivalent": s.equivalent_count,
                "Extends": s.extends_count,
                "Supports": s.supports_count,
                "Net-New AI Gaps": s.net_new_ai_gap_count,
                "Weighted Coverage (%)": s.coverage_percentage,
            }
            for s in report.crosswalk_summaries
        ]
        cov_df = pd.DataFrame(cov_rows)
        col_left, col_right = st.columns([1.2, 1.0])
        with col_left:
            st.subheader("Baseline ICAB Integration Coverage")
            st.dataframe(cov_df, use_container_width=True, hide_index=True)
        with col_right:
            melted = cov_df.melt(
                id_vars=["Target Framework"],
                value_vars=["Equivalent", "Extends", "Supports", "Net-New AI Gaps"],
                var_name="Relation",
                value_name="Control Count",
            )
            fig_cw = px.bar(
                melted,
                x="Target Framework",
                y="Control Count",
                color="Relation",
                barmode="stack",
                title="AI Controls Covered vs. Net-New AI Gaps",
                height=300,
            )
            st.plotly_chart(fig_cw, use_container_width=True)

        st.subheader("Interactive Crosswalk Explorer")
        cw_df = build_crosswalk_dataframe(registry, mappings)
        f1, f2 = st.columns(2)
        fw_filter = f1.multiselect(
            "Filter by Target Framework",
            options=sorted(cw_df["Target Framework"].unique().tolist()),
            default=sorted(cw_df["Target Framework"].unique().tolist()),
        )
        rel_filter = f2.multiselect(
            "Filter by Mapping Relation",
            options=sorted(cw_df["Relation"].unique().tolist()),
            default=sorted(cw_df["Relation"].unique().tolist()),
        )
        filtered_cw = cw_df[
            cw_df["Target Framework"].isin(fw_filter) & cw_df["Relation"].isin(rel_filter)
        ]
        st.dataframe(filtered_cw, use_container_width=True, hide_index=True)

    with tab2:
        st.subheader(f"{report.metadata.supplier_name} — {report.metadata.system_name}")
        st.caption(f"Audit ID: `{report.metadata.audit_id}` | Scope: {report.metadata.scope}")

        m1, m2, m3, m4 = st.columns(4)
        m1.metric("Assurance Rating", report.overall_rating.value)
        m2.metric("Overall Compliance", f"{report.overall_compliance_rate}%")
        m3.metric("Average Maturity", f"{report.overall_maturity} / 5.0")
        m4.metric("Control Gaps", len(report.gaps))

        domain_df = pd.DataFrame(
            [
                {
                    "Framework": d.framework.value,
                    "Domain": d.domain,
                    "Label": f"{d.framework.value} · {d.domain}",
                    "Compliance %": d.compliance_rate,
                    "Avg Maturity": d.average_maturity,
                    "Implemented": d.implemented_count,
                    "Partial": d.partial_count,
                    "Not Implemented": d.not_implemented_count,
                }
                for d in report.domain_scores
            ]
        )
        fig_dom = px.bar(
            domain_df,
            x="Label",
            y="Compliance %",
            color="Framework",
            title="Compliance Rate by Framework & Domain",
            height=360,
        )
        fig_dom.update_layout(xaxis_tickangle=-30, xaxis_title="")
        st.plotly_chart(fig_dom, use_container_width=True)

        st.subheader("Automated Technical Evidence Checks (SHA-256 Trail)")
        if report.evidence_checks:
            ev_df = pd.DataFrame(
                [
                    {
                        "Check ID": ev.check_id,
                        "Verification Check": ev.name,
                        "Linked Controls": ", ".join(ev.control_ids),
                        "Status": ev.status.value.upper(),
                        "SHA-256": ev.sha256 or "N/A",
                        "Details": ev.details,
                    }
                    for ev in report.evidence_checks
                ]
            )
            st.dataframe(ev_df, use_container_width=True, hide_index=True)
        else:
            st.info(
                "Technical artifact verification is disabled or no artifact directory was provided."
            )

        st.subheader("Control Gaps & Evidence Contradictions")
        gap_df = pd.DataFrame(
            [
                {
                    "Control ID": g.control_id,
                    "Framework": g.framework.value,
                    "Domain": g.domain,
                    "Title": g.title,
                    "Declared": g.declared_status.value,
                    "Effective": g.effective_status.value,
                    "Maturity": g.maturity_level,
                    "Downgraded by Evidence": g.downgraded_by_evidence,
                    "Reason": g.reason,
                }
                for g in report.gaps
            ]
        )
        st.dataframe(gap_df, use_container_width=True, hide_index=True)

    with tab3:
        c_left, c_right = st.columns(2)
        with c_left:
            st.plotly_chart(build_risk_comparison_figure(report), use_container_width=True)
        with c_right:
            st.plotly_chart(build_iso31000_heatmap(report), use_container_width=True)

        st.subheader("ISO 31000 Risk Register")
        risk_df = pd.DataFrame(
            [
                {
                    "Risk ID": r.risk_id,
                    "Scenario": r.title,
                    "Domain": r.domain,
                    "Inherent (L×I)": (
                        f"{r.inherent_score} ({r.inherent_likelihood}×{r.inherent_impact})"
                    ),
                    "Control Effectiveness": f"{round(r.control_effectiveness * 100, 1)}%",
                    "Residual Score": r.residual_score,
                    "Risk Level": r.risk_level.value.upper(),
                }
                for r in report.risk_register
            ]
        )
        st.dataframe(risk_df, use_container_width=True, hide_index=True)

        st.subheader("Prioritized Audit Findings")
        sev_options = ["critical", "high", "medium", "low"]
        selected_sevs = st.multiselect(
            "Filter Findings by Severity",
            options=sev_options,
            default=sev_options,
        )
        finding_df = pd.DataFrame(
            [
                {
                    "Finding ID": f.finding_id,
                    "Severity": f.severity.value.upper(),
                    "Source": f.source,
                    "Controls": ", ".join(f.control_ids),
                    "Title": f.title,
                    "Owner": f.owner_role,
                    "SLA (Days)": f.target_days,
                    "Recommendation": f.recommendation,
                }
                for f in report.findings
                if f.severity.value in selected_sevs
            ]
        )
        st.dataframe(finding_df, use_container_width=True, hide_index=True)

    with tab4:
        md_text = render_markdown_report(report)
        html_text = render_html_report(report)

        d1, d2 = st.columns(2)
        d1.download_button(
            label="Download Markdown Report (.md)",
            data=md_text,
            file_name=f"{report.metadata.audit_id.lower()}_report.md",
            mime="text/markdown",
        )
        d2.download_button(
            label="Download HTML Report (.html)",
            data=html_text,
            file_name=f"{report.metadata.audit_id.lower()}_report.html",
            mime="text/html",
        )

        preview_mode = st.radio(
            "Preview Format",
            options=["HTML Report Preview", "Markdown Source"],
            horizontal=True,
        )
        if preview_mode == "HTML Report Preview":
            components.html(html_text, height=780, scrolling=True)
        else:
            st.markdown(md_text)


if __name__ == "__main__":
    render_app()
