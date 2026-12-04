# Framework crosswalk and net-new AI gaps

`frameworks/crosswalk_mappings.yaml` maps **ISO/IEC 42001:2023** and **NIST AI RMF 1.0** onto the **Industrial Cyber Audit Baseline (ICAB)** so auditors can reuse existing IT security checks where they apply and see clearly where new AI controls are needed.

## Relation types

Every mapping carries a relation label and a coverage weight in `[0.0, 1.0]`:

| Relation | Weight range | Meaning in an audit |
| :--- | :---: | :--- |
| `equivalent` | `0.85 - 1.00` | Existing ICAB control covers the AI requirement with minor wording updates. |
| `extends` | `0.60 - 0.80` | Existing cyber control covers the governance or process shell, but needs an AI-specific annex or artifact. |
| `supports` | `0.35 - 0.55` | Baseline control addresses part of the risk (such as SAST or backups) while leaving ML-specific threats open. |
| `net_new_ai_gap` | `0.00 - 0.25` | No traditional IT audit equivalent exists; new audit criteria must be added. |

## Coverage numbers

Running `audit-mapper crosswalk` across the 52 built-in controls (`20` ICAB, `16` ISO/IEC 42001, `16` NIST AI RMF) gives:

| Target AI framework | Total controls | Mapped from ICAB | Equivalent | Extends | Supports | Net-new AI gaps | Weighted coverage |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| ISO/IEC 42001:2023 | 16 | 12 | 0 | 8 | 4 | 4 | 44.7% |
| NIST AI RMF 1.0 | 16 | 10 | 2 | 3 | 5 | 6 | 36.2% |

Five extra harmonization links (`CW-AIMS-NIST-01` to `CW-AIMS-NIST-05`) connect overlapping ISO/IEC 42001 and NIST AI RMF requirements (Impact Assessments, Model Cards, Validation Reports, and Drift Telemetry) so auditors only collect shared evidence once.

## Net-new AI gaps (`net_new_ai_gap`)

Ten controls in the target frameworks have no direct counterpart in traditional cyber baselines:

### ISO/IEC 42001:2023
* `AIMS-GOV-03` (AI Competence & Responsible Engineering Training): standard security awareness misses ML failure modes, dataset bias, and automation bias.
* `AIMS-RSK-02` (AI System Impact Assessment): CIA-triad risk assessments do not evaluate downstream mission and stakeholder harms.
* `AIMS-HUM-01` (Human Oversight & Override Mechanisms): traditional IT baselines lack human-in-the-loop review and decision override requirements.
* `AIMS-TRN-01` (AI System Documentation & Model Cards): standard software docs omit intended operating bounds, evaluation slices, and known ML limitations.

### NIST AI RMF 1.0
* `NIST-MAP-1.1` (Intended Purpose & Operational Context Mapping): requires documenting operating envelopes and prohibited uses.
* `NIST-MAP-2.3` (Scientific Integrity, Limitations & Failure Modes): requires explicit statistical uncertainty and failure-mode boundaries.
* `NIST-MAP-3.4` (Operator Proficiency & Human Oversight Context): checks whether operators get usable confidence and explainability cues to challenge model outputs.
* `NIST-MEA-1.1` (Quantitative Evaluation Metrics & Test Methodology): ties statistical metrics (F1, FNR) to mission tolerance thresholds.
* `NIST-MEA-2.5` (Reliability, Accuracy & Out-of-Distribution Testing): tests model behavior under degraded sensors and distribution shifts.
* `NIST-MEA-2.11` (Subgroup Error & Bias Evaluation): requires disaggregated error metrics across operational slices such as geographies or sensor regimes.
