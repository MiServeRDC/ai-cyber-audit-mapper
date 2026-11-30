# Framework Crosswalk & Net-New AI Gaps

This document explains how `frameworks/crosswalk_mappings.yaml` integrates **ISO/IEC 42001:2023** and **NIST AI RMF 1.0** into the **Industrial Cyber Audit Baseline (ICAB)** without duplicating standard IT controls.

---

## 1. Mapping Taxonomy

Every control relationship is explicitly typed and weighted in `[0.0, 1.0]`:

| Relation | Weight Range | Audit Interpretation |
| :--- | :---: | :--- |
| `equivalent` | `0.85 – 1.00` | Existing baseline control satisfies the AI requirement with minor wording updates. |
| `extends` | `0.60 – 0.80` | Existing cyber control covers governance/process structure, but requires an AI-specific annex or artifact. |
| `supports` | `0.35 – 0.55` | Baseline control mitigates part of the risk (e.g., SAST or backups) while leaving core ML vectors uncovered. |
| `net_new_ai_gap` | `0.00 – 0.25` | No traditional IT/cybersecurity audit equivalent exists; dedicated AI audit criteria must be introduced. |

---

## 2. Empirical Crosswalk Coverage

Running `audit-mapper crosswalk` on the 52 built-in controls (`20` ICAB, `16` ISO/IEC 42001, `16` NIST AI RMF) yields:

| Target AI Framework | Total Controls | Mapped from ICAB | Equivalent | Extends | Supports | Net-New AI Gaps | Weighted Coverage |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **ISO/IEC 42001:2023** | 16 | 12 | 0 | 8 | 4 | **4** | **44.7%** |
| **NIST AI RMF 1.0** | 16 | 10 | 2 | 3 | 5 | **6** | **36.2%** |

Additionally, 5 cross-harmonization mappings (`CW-AIMS-NIST-01` to `CW-AIMS-NIST-05`) link overlapping ISO/IEC 42001 and NIST AI RMF controls (such as Impact Assessments, Model Cards, Validation Reports, and Drift Telemetry) so auditors collect shared evidence once.

---

## 3. Identified Net-New AI Gaps (`net_new_ai_gap`)

Traditional cyber baselines fail to cover **10 AI-specific requirements** across the two frameworks:

### ISO/IEC 42001:2023
* **`AIMS-GOV-03` (AI Competence & Responsible Engineering Training):** Cyber awareness does not cover ML failure modes, dataset bias, or automation bias.
* **`AIMS-RSK-02` (AI System Impact Assessment):** Traditional CIA triad risk assessments do not evaluate downstream mission and stakeholder harms.
* **`AIMS-HUM-01` (Human Oversight & Override Mechanisms):** Cyber baselines lack requirements for human-in-the-loop review and decision overrides.
* **`AIMS-TRN-01` (AI System Documentation & Model Cards):** Standard software documentation omits intended operational bounds, confidence metrics, and known ML limitations.

### NIST AI RMF 1.0
* **`NIST-MAP-1.1` (Intended Purpose & Operational Context Mapping):** Requires explicit documentation of operating envelopes and prohibited uses.
* **`NIST-MAP-2.3` (Scientific Integrity, Limitations & Failure Modes):** Requires statistical uncertainty and failure-mode boundaries.
* **`NIST-MAP-3.4` (Operator Proficiency & Human Oversight Context):** Evaluates whether operators receive usable confidence/explainability cues to challenge model outputs.
* **`NIST-MEA-1.1` (Quantitative Evaluation Metrics & Test Methodology):** Ties statistical metrics (F1, FNR) to mission tolerance thresholds.
* **`NIST-MEA-2.5` (Reliability, Accuracy & Out-of-Distribution Testing):** Tests robustness under degraded sensor regimes and unseen data shifts.
* **`NIST-MEA-2.11` (Subgroup Error & Bias Evaluation):** Requires disaggregated performance evaluation across operational slices (e.g., geographic biomes or sensor modes).
