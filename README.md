# ai-cyber-audit-mapper

[![CI](https://github.com/MiServeRDC/ai-cyber-audit-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/MiServeRDC/ai-cyber-audit-mapper/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A Python CLI and dashboard for mapping AI governance standards (**ISO/IEC 42001:2023** and **NIST AI RMF 1.0**) onto an industrial cyber internal audit baseline, checking supplier technical artifacts, and generating ISO 31000 risk registers and audit reports.

Because agency and corporate internal audit frameworks are proprietary, this repository uses an open baseline called **ICAB (Industrial Cyber Audit Baseline)** modeled on ISO/IEC 27001/27002, NIST CSF 2.0, NIST SSDF, CSA CCM, OWASP, SCF, ISO 31000, and ISACA/IIA practices.

## Why I built this

Standard cyber audits verify access control, encryption, secure SDLC, and centralized logging. When a supplier adds machine learning to a ground-segment or critical-infrastructure pipeline, those controls only cover part of the problem: **44.7%** of ISO/IEC 42001:2023 and **36.2%** of NIST AI RMF 1.0 by weighted crosswalk coverage in this model. Requirements like AI impact assessments, training-data provenance, out-of-distribution tests, drift monitoring, and human override gates are easy to miss unless the audit baseline accounts for them explicitly.

I wrote `ai-cyber-audit-mapper` to test a practical workflow for bridging that gap:
1. Map ICAB controls against `ISO_42001` and `NIST_AI_RMF` with typed relations (`equivalent`, `extends`, `supports`, `net_new_ai_gap`).
2. Compare a supplier's self-assessment against deterministic checks on actual technical artifacts (`model_card.yaml`, `ai_bom.json`, `pipeline_config.yaml`) with SHA-256 file hashes.
3. Score inherent and residual risk across eight supply-chain scenarios using ISO 31000.
4. Export Markdown and HTML audit reports and inspect results in a Streamlit dashboard.

## Architecture

```mermaid
flowchart LR
    FW["frameworks/*.yaml<br/>ICAB (20), ISO 42001 (16), NIST AI RMF (16)"] --> LD["loader.py<br/>Pydantic v2 + integrity"]
    CW["crosswalk_mappings.yaml<br/>37 mappings"] --> LD
    IN["assessment_input.yaml"] --> LD
    ART["Supplier artifacts<br/>model_card, ai_bom, pipeline_config"] --> EV["evidence_checker.py<br/>Checks + SHA-256"]

    LD --> AN["analyzer.py<br/>Coverage + gap reconciliation"]
    EV --> AN
    AN --> RK["risk_engine.py<br/>ISO 31000 register"]
    AN --> RG["report_generator.py<br/>Jinja2 MD and HTML"]
    RK --> RG

    RG --> CLI["cli.py (Typer)"]
    RG --> UI["ui/app.py (Streamlit)"]
```

## Quickstart

Install locally:

```bash
git clone https://github.com/MiServeRDC/ai-cyber-audit-mapper.git
cd ai-cyber-audit-mapper
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

Validate the YAML control datasets and inspect crosswalk coverage:

```bash
audit-mapper validate
audit-mapper crosswalk
audit-mapper crosswalk --target ISO_42001
```

Run the audit pipeline on the included Helios Earth Observation Analytics (HEOA) case study:

```bash
audit-mapper audit \
  --assessment examples/helios_eo_analytics/assessment_input.yaml \
  --artifacts examples/helios_eo_analytics/artifacts \
  --out-dir examples/helios_eo_analytics/output
```

Sample generated reports are already in [`examples/helios_eo_analytics/output/audit_report.md`](examples/helios_eo_analytics/output/audit_report.md) and [`examples/helios_eo_analytics/output/audit_report.html`](examples/helios_eo_analytics/output/audit_report.html).

Start the Streamlit UI or run the test suite:

```bash
streamlit run ui/app.py
ruff check .
pytest -v
```

## Case study: Helios Earth Observation Analytics (HEOA)

HEOA is a simulated supplier delivering a Sentinel-2 wildfire anomaly detection pipeline (`v2.3.1`). On traditional IT security domains (Governance, IAM, Data Protection, Secure Engineering, Supply Chain Assurance), HEOA scores 75% to 100%. Once the AI frameworks and artifact checks run, the overall picture changes:

| Metric | Result |
| :--- | :--- |
| Overall Assurance Rating | Unsatisfactory |
| Overall Compliance Rate | 73.1% |
| Average Control Maturity | 2.83 / 5.0 |
| Findings Breakdown | 3 Critical, 8 High, 5 Medium, 5 Low |
| Top Residual Risk (`RSK-02`) | 18.17 / 25 (`CRITICAL`) - uncontrolled autonomous decisions without human oversight |

In `examples/helios_eo_analytics/artifacts/`, `model_card.yaml` (`EV-01`) and `ai_bom.json` (`EV-02`) pass, while `pipeline_config.yaml` trips two contradictions:
* `EV-03B FAIL`: `audit_logging.retention_days` is `90` (below the 180-day requirement), contradicting HEOA's statements under `ICAB-MON-01` and `AIMS-MON-01`.
* `EV-03C FAIL`: `drift_monitoring.enabled` and `human_approval_required` are both `false`, contradicting `AIMS-HUM-01` and `AIMS-MON-02`.

## Repository layout

```text
ai-cyber-audit-mapper/
├── frameworks/                    # ICAB (20), ISO/IEC 42001 (16), NIST AI RMF (16), crosswalk (37)
├── src/audit_mapper/
│   ├── models.py                  # Pydantic v2 schemas
│   ├── loader.py                  # YAML loaders and referential integrity checks
│   ├── analyzer.py                # Crosswalk coverage, gap reconciliation, finding generation
│   ├── risk_engine.py             # ISO 31000 inherent vs. residual risk scoring
│   ├── evidence_checker.py        # Artifact checks with SHA-256 digests
│   ├── report_generator.py        # Jinja2 Markdown and HTML report export
│   ├── cli.py                     # Typer + Rich CLI (`validate`, `crosswalk`, `audit`)
│   └── templates/                 # Report templates (`audit_report.md.j2`, `audit_report.html.j2`)
├── ui/app.py                      # 4-tab Streamlit + Plotly dashboard
├── examples/helios_eo_analytics/  # Simulated aerospace contractor case study and sample reports
├── docs/                          # Methodology, crosswalk notes, and case study walkthrough
└── tests/                         # 32 pytest checks (schemas, integrity, engine, CLI, UI)
```

## Notes and documentation

* [Audit and risk methodology](docs/METHODOLOGY.md)
* [Framework crosswalk and net-new AI gaps](docs/FRAMEWORK_CROSSWALK.md)
* [HEOA case study walkthrough](docs/CASE_STUDY_HEOA.md)
