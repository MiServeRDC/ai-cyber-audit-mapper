# Audit & Risk Methodology

This document describes the engineering and governance methodology behind `ai-cyber-audit-mapper`.

---

## 1. Standards & Assurance Grounding

The tool models a multi-standard cyber internal audit workflow aligned with:
* **Baseline Industrial Security:** ISO/IEC 27001:2022, NIST CSF 2.0, NIST SSDF (SP 800-218), CSA Cloud Controls Matrix (CCM), OWASP ASVS/ML Top 10, Secure Control Framework (SCF), and CMMC.
* **AI Governance & Risk:** ISO/IEC 42001:2023 (AIMS), NIST AI RMF 1.0 (*Govern, Map, Measure, Manage*), and FAICP trustworthiness principles.
* **Risk Management & Internal Audit Practice:** ISO 31000:2018 quantitative risk scoring and ISACA/IIA evidence-based assurance (*Global Internal Audit Standards*).

---

## 2. Control Reconciliation & Evidence Verification

Questionnaire-based supplier audits frequently suffer from optimism bias or configuration drift between policy documents and live pipelines. `audit_mapper` reconciles two inputs in `analyzer.py`:

1. **Declared State (`assessment_input.yaml`):** Supplier status (`implemented`, `partially_implemented`, `not_implemented`, `not_applicable`) and maturity (`0..5`).
2. **Deterministic Technical Checks (`evidence_checker.py`):**

| Check ID | Artifact | Controls Linked | Verification Criteria |
| :--- | :--- | :--- | :--- |
| `EV-01` | `model_card.yaml` | `AIMS-TRN-01`, `NIST-MAP-1.1`, `NIST-MAP-2.3` | Non-empty `model_id`, `version`, `intended_use`, `known_limitations`, `human_oversight_protocol`, `evaluation_metrics`. |
| `EV-02` | `ai_bom.json` | `ICAB-ENG-02`, `AIMS-SUP-02`, `NIST-MAN-3.1` | Non-empty `model_artifacts` and `datasets` with source, license, and SHA-256 digests, plus dependency list. |
| `EV-03A` | `pipeline_config.yaml` | `ICAB-DAT-02` | `encryption_at_rest == true` and `tls_enabled == true`. |
| `EV-03B` | `pipeline_config.yaml` | `ICAB-MON-01`, `AIMS-MON-01` | `audit_logging.enabled == true` and `retention_days >= 180`. |
| `EV-03C` | `pipeline_config.yaml` | `AIMS-HUM-01`, `AIMS-MON-02`, `NIST-MAN-2.2`, `NIST-MAN-4.1` | `drift_monitoring.enabled == true` and `human_approval_required == true`. |

Every inspected artifact is hashed with **SHA-256** (`compute_sha256`) so auditors retain cryptographic proof of the exact file version examined.

### Downgrade Rule
If a control is declared `implemented` but a linked technical check returns `FAIL` or `MISSING`:
* Its effective status is downgraded to `partially_implemented`.
* Its maturity is capped at `2`.
* It is flagged as `downgraded_by_evidence = True` and elevated to a **`CRITICAL`** audit finding (`source = evidence_contradiction`, 30-day remediation SLA).

---

## 3. Compliance & Assurance Rating Rules

For each domain and across all applicable controls:

$$\text{Compliance Rate (\%)} = \frac{\text{Implemented} + 0.5 \times \text{Partially Implemented}}{\text{Applicable Controls}} \times 100$$

The overall ISACA/IIA assurance rating is derived deterministically:
* **Unsatisfactory:** Overall compliance `< 50.0%` OR `>= 2` `CRITICAL` findings.
* **Needs Improvement:** Overall compliance `< 85.0%` OR `1` `CRITICAL` finding OR `>= 2` `HIGH` findings.
* **Satisfactory:** Otherwise.

---

## 4. ISO 31000 Quantitative Risk Scoring

`risk_engine.py` evaluates 8 predefined aerospace and AI supply-chain risk scenarios (`RSK-01` to `RSK-08`):

1. **Inherent Risk (`1..25`):**
   $$\text{Inherent Score} = \text{Likelihood}_{1..5} \times \text{Impact}_{1..5}$$
2. **Control Effectiveness (`0.0..1.0`):**
   For each assessed applicable control linked to the scenario:
   $$\text{Score}_c = \text{Base}_c \times \left(0.5 + 0.5 \cdot \frac{\text{Maturity}_c}{5}\right) \times \text{EvidencePenalty}_c$$
   where $\text{Base}_c \in \{1.0, 0.5, 0.0\}$ and $\text{EvidencePenalty}_c = 0.75$ if downgraded by technical evidence.
3. **Residual Risk (`0.0..25.0`):**
   $$\text{Residual Score} = \text{Inherent Score} \times (1 - 0.75 \times \text{Control Effectiveness})$$
   Mitigation is capped at 75% so high-consequence scenarios never collapse to zero residual risk.

Risk severity thresholds: `Critical` (`>= 16.0`), `High` (`10.0–15.99`), `Medium` (`5.0–9.99`), `Low` (`< 5.0`).
