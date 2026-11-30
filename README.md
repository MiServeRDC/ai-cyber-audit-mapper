# AI & Cyber Audit Framework Mapper (`ai-cyber-audit-mapper`)

[![CI](https://github.com/MiServeRDC/ai-cyber-audit-mapper/actions/workflows/ci.yml/badge.svg)](https://github.com/MiServeRDC/ai-cyber-audit-mapper/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

An audit-as-code toolkit for integrating emerging AI governance and cybersecurity frameworks (**ISO/IEC 42001:2023**, **NIST AI RMF 1.0**, and **FAICP**-aligned principles) into an industrial cyber internal audit baseline (**ISO/IEC 27001/27002**, **NIST CSF 2.0**, **NIST SSDF**, **CSA CCM**, **OWASP**, **SCF**, **ISO 31000**, and **ISACA/IIA** audit practices).

> **Note on scope:** Because proprietary agency audit baselines are internal, this repository models an open, standards-based **Industrial Cyber Audit Baseline (ICAB)** and demonstrates how to integrate AI requirements, verify supplier technical artifacts, quantify residual risk, and produce ISACA/IIA-style audit reports.

---

## Why This Exists

Traditional cyber internal audits check whether suppliers manage access control, cryptography, secure software development, and centralized logging. When a space or critical-infrastructure supplier introduces machine learning into a pipeline (for example, satellite imagery triage), those baseline controls only cover **44.7%** of **ISO/IEC 42001:2023** and **36.2%** of **NIST AI RMF 1.0** (weighted coverage in this model). Requirements such as AI system impact assessments, training-data provenance, out-of-distribution testing, drift monitoring, and human override gates remain unaddressed unless explicitly integrated.

`ai-cyber-audit-mapper` solves this in one repeatable workflow:
1. **Maps** traditional industrial cyber controls (`ICAB`) to `ISO_42001` and `NIST_AI_RMF` using typed relationships (`equivalent`, `extends`, `supports`, `net_new_ai_gap`).
2. **Reconciles** supplier questionnaire declarations against deterministic **technical artifact checks** (`model_card.yaml`, `ai_bom.json`, `pipeline_config.yaml`) stamped with **SHA-256** audit-trail digests.
3. **Quantifies** inherent vs. residual risk across 8 supply-chain scenarios under **ISO 31000**.
4. **Exports** board-ready **Markdown** and **HTML** Internal Audit Reports and provides an interactive **Streamlit + Plotly** dashboard.

---

## Architecture

```mermaid
flowchart LR
    FW["frameworks/*.yaml<br/>ICAB (20) + ISO 42001 (16) + NIST AI RMF (16)"] --> LD["loader.py<br/>Pydantic v2 + Integrity"]
    CW["crosswalk_mappings.yaml<br/>37 Typed Mappings"] --> LD
    IN["Supplier Input<br/>assessment_input.yaml"] --> LD
    ART["Technical Artifacts<br/>model_card, ai_bom, pipeline_config"] --> EV["evidence_checker.py<br/>Deterministic Checks + SHA-256"]

    LD --> AN["analyzer.py<br/>Crosswalk + Gap Reconciliation"]
    EV --> AN
    AN --> RK["risk_engine.py<br/>ISO 31000 Risk Register"]
    AN --> RG["report_generator.py<br/>Jinja2 MD & HTML"]
    RK --> RG

    RG --> CLI["cli.py (Typer + Rich)"]
    RG --> UI["ui/app.py (Streamlit + Plotly)"]
```

---

## Quickstart

### 1. Install

```bash
git clone https://github.com/MiServeRDC/ai-cyber-audit-mapper.git
cd ai-cyber-audit-mapper
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
```

### 2. Validate Frameworks & Inspect Crosswalk Coverage

```bash
audit-mapper validate
audit-mapper crosswalk
audit-mapper crosswalk --target ISO_42001
```

### 3. Run the Simulated Aerospace Supply-Chain Audit (HEOA Case Study)

```bash
audit-mapper audit \
  --assessment examples/helios_eo_analytics/assessment_input.yaml \
  --artifacts examples/helios_eo_analytics/artifacts \
  --out-dir examples/helios_eo_analytics/output
```

Pre-generated outputs are committed for immediate inspection:
* [`examples/helios_eo_analytics/output/audit_report.md`](examples/helios_eo_analytics/output/audit_report.md)
* [`examples/helios_eo_analytics/output/audit_report.html`](examples/helios_eo_analytics/output/audit_report.html)

### 4. Launch the Interactive Dashboard

```bash
streamlit run ui/app.py
```

### 5. Run Linting & Automated Tests

```bash
ruff check .
pytest -v
```

---

## Case Study Snapshot: Helios Earth Observation Analytics (HEOA)

HEOA is a simulated ground-segment supplier delivering a Sentinel-2 wildfire anomaly detection pipeline (`v2.3.1`). On traditional cyber hygiene, HEOA scores strongly (100% across Governance, IAM, Data Protection, Secure Engineering, and Supply Chain Assurance). Running the integrated AI + technical evidence audit reveals why traditional audits alone are insufficient:

| Metric | Result |
| :--- | :--- |
| **Overall Assurance Rating** | **Unsatisfactory** |
| **Overall Compliance Rate** | **73.1%** |
| **Average Control Maturity** | **2.83 / 5.0** |
| **Findings Breakdown** | **3 Critical**, 8 High, 5 Medium, 5 Low |
| **Top Residual Risk (`RSK-02`)** | **18.17 / 25 (`CRITICAL`)** — Uncontrolled autonomous decisions without human oversight |

Specifically, `evidence_checker.py` verifies `model_card.yaml` (`PASS`) and `ai_bom.json` (`PASS`), but flags two contradictions in `pipeline_config.yaml`:
* **`EV-03B FAIL`:** `audit_logging.retention_days` is `90` (below the 180-day minimum), contradicting supplier claims under `ICAB-MON-01` and `AIMS-MON-01`.
* **`EV-03C FAIL`:** `drift_monitoring.enabled` and `human_approval_required` are both `false`, contradicting `AIMS-HUM-01` and `AIMS-MON-02`.

---

## Repository Structure

```text
ai-cyber-audit-mapper/
├── frameworks/                    # ICAB (20), ISO/IEC 42001 (16), NIST AI RMF (16), Crosswalk (37)
├── src/audit_mapper/
│   ├── models.py                  # Strict Pydantic v2 schemas
│   ├── loader.py                  # YAML loaders & referential integrity checks
│   ├── analyzer.py                # Crosswalk coverage, gap reconciliation, finding generator
│   ├── risk_engine.py             # ISO 31000 inherent vs. residual risk calculations
│   ├── evidence_checker.py        # Deterministic artifact checks with SHA-256 digests
│   ├── report_generator.py        # Jinja2 Markdown & auto-escaped HTML report rendering
│   ├── cli.py                     # Typer + Rich CLI (`validate`, `crosswalk`, `audit`)
│   └── templates/                 # Report templates (`audit_report.md.j2`, `audit_report.html.j2`)
├── ui/app.py                      # 4-tab Streamlit + Plotly dashboard
├── examples/helios_eo_analytics/  # Complete aerospace contractor case study + sample outputs
├── docs/                          # Methodology, crosswalk design, and case study notes
└── tests/                         # 32 unit, integration, CLI, and Streamlit AppTest checks
```

---

## Documentation

* [Audit & Risk Methodology](docs/METHODOLOGY.md)
* [Framework Crosswalk & Net-New AI Gaps](docs/FRAMEWORK_CROSSWALK.md)
* [Helios EO Analytics (HEOA) Case Study Walkthrough](docs/CASE_STUDY_HEOA.md)
