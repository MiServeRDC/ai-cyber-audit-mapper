# Audit and risk methodology

This note documents how `ai-cyber-audit-mapper` scores controls, reconciles supplier claims with technical artifacts, and computes ISO 31000 residual risk.

## Standards used as reference

* Baseline industrial controls (`ICAB`): ISO/IEC 27001:2022, NIST CSF 2.0, NIST SSDF (SP 800-218), CSA Cloud Controls Matrix (CCM), OWASP ASVS and ML Top 10, Secure Control Framework (SCF), and CMMC.
* AI governance and risk: ISO/IEC 42001:2023 (AIMS), NIST AI RMF 1.0 (Govern, Map, Measure, Manage), and FAICP trustworthiness principles.
* Risk scoring and audit methodology: ISO 31000:2018 and ISACA/IIA internal audit guidance.

## Reconciling declarations with technical evidence

Questionnaire answers often diverge from what is actually deployed in staging or production. `analyzer.py` combines two inputs:

1. The supplier assessment (`assessment_input.yaml`), which records declared status (`implemented`, `partially_implemented`, `not_implemented`, `not_applicable`) and maturity (`0..5`).
2. Deterministic artifact checks run by `evidence_checker.py`:

| Check ID | Artifact | Linked controls | What is checked |
| :--- | :--- | :--- | :--- |
| `EV-01` | `model_card.yaml` | `AIMS-TRN-01`, `NIST-MAP-1.1`, `NIST-MAP-2.3` | Non-empty `model_id`, `version`, `intended_use`, `known_limitations`, `human_oversight_protocol`, `evaluation_metrics`. |
| `EV-02` | `ai_bom.json` | `ICAB-ENG-02`, `AIMS-SUP-02`, `NIST-MAN-3.1` | Non-empty `model_artifacts` and `datasets` with source, license, and SHA-256 digests, plus dependency list. |
| `EV-03A` | `pipeline_config.yaml` | `ICAB-DAT-02` | `encryption_at_rest == true` and `tls_enabled == true`. |
| `EV-03B` | `pipeline_config.yaml` | `ICAB-MON-01`, `AIMS-MON-01` | `audit_logging.enabled == true` and `retention_days >= 180`. |
| `EV-03C` | `pipeline_config.yaml` | `AIMS-HUM-01`, `AIMS-MON-02`, `NIST-MAN-2.2`, `NIST-MAN-4.1` | `drift_monitoring.enabled == true` and `human_approval_required == true`. |

Each inspected file is hashed with SHA-256 (`compute_sha256`) so the report records the exact artifact state examined.

When a control is declared `implemented` but a linked check returns `FAIL` or `MISSING`:
* Effective status drops to `partially_implemented`.
* Maturity is capped at `2`.
* `downgraded_by_evidence` is set to `True` and a `CRITICAL` finding (`source = evidence_contradiction`, 30-day SLA) is generated.

## Compliance and assurance rating

For each domain and overall across applicable controls:

```text
compliance_rate = ((implemented + 0.5 * partially_implemented) / applicable_controls) * 100
```

Overall rating thresholds:
* `Unsatisfactory`: compliance `< 50.0%` OR at least 2 `CRITICAL` findings.
* `Needs Improvement`: compliance `< 85.0%` OR 1 `CRITICAL` finding OR at least 2 `HIGH` findings.
* `Satisfactory`: all other cases.

## ISO 31000 risk register calculation

`risk_engine.py` evaluates eight supply-chain risk scenarios (`RSK-01` to `RSK-08`):

1. `inherent_score = likelihood * impact` (`1..25`).
2. For each assessed applicable control linked to the scenario:
   `score_c = base_c * (0.5 + 0.5 * (maturity_c / 5)) * evidence_penalty_c`, where `base_c` is `1.0` (implemented), `0.5` (partial), or `0.0` (not implemented), and `evidence_penalty_c` is `0.75` if downgraded by technical evidence.
3. `control_effectiveness` is the mean `score_c` across assessed controls (or `0.0` if none were assessed).
4. `residual_score = round(inherent_score * (1.0 - 0.75 * control_effectiveness), 2)`. Mitigation is capped at 75% so high-impact scenarios never drop to zero residual risk.

Severity tiers: `Critical` (`>= 16.0`), `High` (`10.0 - 15.99`), `Medium` (`5.0 - 9.99`), `Low` (`< 5.0`).
