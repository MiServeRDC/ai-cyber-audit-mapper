# Cyber & AI Internal Audit Report

**Audit ID:** ESA-SC-AUD-2026-042  
**Date:** 2026-11-30  
**Auditor:** Cyber Internal Audit Section (Simulated Engagement)  
**Supplier:** Helios Earth Observation Analytics (HEOA)  
**Target System:** Sentinel-2 Wildfire Anomaly Detection Pipeline (v2.3.1)  
**Scope:** Pre-acceptance supply chain cyber and AI internal audit covering ground-segment inference infrastructure, model governance, data provenance, and operational assurance.  

---

## 1. Executive Summary

| Metric | Value |
| :--- | :--- |
| **Overall Assurance Rating** | **Unsatisfactory** |
| **Overall Compliance Rate** | 73.1% |
| **Average Control Maturity (0–5)** | 2.83 / 5.0 |
| **Total Control Gaps Identified** | 21 |
| **Critical Findings** | 3 |
| **High Findings** | 8 |
| **Medium Findings** | 5 |
| **Low Findings** | 5 |

This internal audit evaluated **Helios Earth Observation Analytics (HEOA)** (*Sentinel-2 Wildfire Anomaly Detection Pipeline (v2.3.1)*) against an integrated baseline combining the **Industrial Cyber Audit Baseline (ICAB)** with **ISO/IEC 42001:2023 (AIMS)** and **NIST AI RMF 1.0**, utilizing **ISO 31000** quantitative risk scoring and **ISACA/IIA** evidence verification principles.

---

## 2. Framework Integration & Crosswalk Coverage

The table below summarizes how traditional industrial cyber audit controls (`ICAB`) cover emerging AI governance and assurance requirements, highlighting **Net-New AI Gaps** that require dedicated audit criteria.

| Target AI Framework | Total Controls | Mapped from ICAB | Equivalent | Extends | Supports | Net-New AI Gaps | Weighted Coverage |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| ISO_42001 | 16 | 12 | 0 | 8 | 4 | 4 | 44.7% |
| NIST_AI_RMF | 16 | 10 | 2 | 3 | 5 | 6 | 36.2% |

---

## 3. Domain Maturity & Compliance Scorecard

| Framework | Domain | Applicable | Implemented | Partial | Not Impl. | Compliance % | Avg Maturity |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| ICAB | Governance | 3 | 3 | 0 | 0 | 100.0% | 3.67 |
| ICAB | Risk Management | 2 | 1 | 1 | 0 | 75.0% | 3.5 |
| ICAB | Access & Identity | 2 | 2 | 0 | 0 | 100.0% | 4.0 |
| ICAB | Data Protection | 3 | 3 | 0 | 0 | 100.0% | 4.0 |
| ICAB | Secure Engineering | 4 | 4 | 0 | 0 | 100.0% | 3.75 |
| ICAB | Supply Chain Assurance | 3 | 3 | 0 | 0 | 100.0% | 3.33 |
| ICAB | Logging & Incident Response | 3 | 2 | 1 | 0 | 83.3% | 3.0 |
| ISO_42001 | Context & Leadership | 3 | 1 | 1 | 1 | 50.0% | 2.0 |
| ISO_42001 | AI Risk & Impact Assessment | 2 | 0 | 1 | 1 | 25.0% | 1.0 |
| ISO_42001 | AI Governance & Lifecycle | 2 | 1 | 1 | 0 | 75.0% | 2.5 |
| ISO_42001 | Data & Third-Party Assurance | 4 | 3 | 1 | 0 | 87.5% | 3.25 |
| ISO_42001 | Transparency & Human Oversight | 2 | 1 | 1 | 0 | 75.0% | 3.0 |
| ISO_42001 | Monitoring & Continual Improvement | 3 | 0 | 3 | 0 | 50.0% | 1.67 |
| NIST_AI_RMF | GOVERN | 4 | 3 | 1 | 0 | 87.5% | 3.0 |
| NIST_AI_RMF | MAP | 4 | 2 | 0 | 2 | 50.0% | 2.25 |
| NIST_AI_RMF | MEASURE | 4 | 1 | 1 | 2 | 37.5% | 2.25 |
| NIST_AI_RMF | MANAGE | 4 | 1 | 2 | 1 | 50.0% | 2.0 |

---

## 4. Technical Evidence Verification (Audit Trail)

| Check ID | Verification Check | Linked Controls | Status | SHA-256 Digest | Details |
| :--- | :--- | :--- | :---: | :--- | :--- |
| EV-01 | Model Card Completeness | AIMS-TRN-01, NIST-MAP-1.1, NIST-MAP-2.3 | **PASS** | `e64f6cf5d33e...` | Verified model_card.yaml for model 'sentinel2-wildfire-anomaly-v2' (v2.3.1) with all required transparency fields. |
| EV-02 | AI-BOM Provenance & Hashing | ICAB-ENG-02, AIMS-SUP-02, NIST-MAN-3.1 | **PASS** | `7354ec380f42...` | Verified AI-BOM with 1 model artifact(s) and 2 dataset(s) with cryptographic hashes. |
| EV-03A | Pipeline Cryptography (At-Rest & TLS) | ICAB-DAT-02 | **PASS** | `3123a37d561d...` | Verified encryption_at_rest=true and tls_enabled=true. |
| EV-03B | Inference Audit Logging & Retention | ICAB-MON-01, AIMS-MON-01 | **FAIL** | `3123a37d561d...` | Audit logging deficiency: audit_logging.retention_days (90) is below 180 days. |
| EV-03C | Drift Monitoring & Human Approval Gate | AIMS-HUM-01, AIMS-MON-02, NIST-MAN-2.2, NIST-MAN-4.1 | **FAIL** | `3123a37d561d...` | AI operational control gap: drift_monitoring.enabled is not true; human_approval_required is not true. |

---

## 5. Audit Findings & Non-Conformities

### FND-002 — Technical Evidence Contradiction: Centralized Audit Logging & Log Retention (ICAB-MON-01)
* **Severity:** `CRITICAL` | **Source:** `evidence_contradiction` | **Controls:** ICAB-MON-01
* **Owner:** Platform & Security Engineering Lead | **Target Remediation:** 30 days
* **Observation:** [EV-03B FAIL] Audit logging deficiency: audit_logging.retention_days (90) is below 180 days.
* **Recommendation:** Extend ICAB-MON-01 logging schemas to include AI inference correlation IDs, model version, and override events.

### FND-009 — Technical Evidence Contradiction: Human Oversight & Override Mechanisms (AIMS-HUM-01)
* **Severity:** `CRITICAL` | **Source:** `evidence_contradiction` | **Controls:** AIMS-HUM-01
* **Owner:** Lead ML Engineer | **Target Remediation:** 30 days
* **Observation:** [EV-03C FAIL] AI operational control gap: drift_monitoring.enabled is not true; human_approval_required is not true.
* **Recommendation:** Mandate documented human-oversight thresholds and verified override gates for autonomous or decision-support AI.

### FND-010 — Technical Evidence Contradiction: AI Inference Logging & Decision Traceability (AIMS-MON-01)
* **Severity:** `CRITICAL` | **Source:** `evidence_contradiction` | **Controls:** AIMS-MON-01
* **Owner:** Platform & Security Engineering Lead | **Target Remediation:** 30 days
* **Observation:** [EV-03B FAIL] Audit logging deficiency: audit_logging.retention_days (90) is below 180 days.
* **Recommendation:** Extend ICAB-MON-01 logging schemas to include AI inference correlation IDs, model version, and override events.

### FND-004 — Control Implementation Gap: AI Competence & Responsible Engineering Training (AIMS-GOV-03)
* **Severity:** `HIGH` | **Source:** `assessment_gap` | **Controls:** AIMS-GOV-03
* **Owner:** AI & Security Governance Lead | **Target Remediation:** 45 days
* **Observation:** Net-new AI gap; operators lack training on ML failure modes and automation bias.
* **Recommendation:** Introduce a mandatory AI engineering and operator safety competence check into supplier onboarding audits.

### FND-006 — Control Implementation Gap: AI System Impact Assessment (AIMS-RSK-02)
* **Severity:** `HIGH` | **Source:** `assessment_gap` | **Controls:** AIMS-RSK-02
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 45 days
* **Observation:** Critical ISO 42001 Clause 6.1.4 net-new AI gap.
* **Recommendation:** Require an AI System Impact Assessment (AIIA) before production release of mission-relevant AI components.

### FND-011 — Technical Evidence Contradiction: Continuous Model Performance & Drift Monitoring (AIMS-MON-02)
* **Severity:** `HIGH` | **Source:** `evidence_contradiction` | **Controls:** AIMS-MON-02
* **Owner:** Platform & Security Engineering Lead | **Target Remediation:** 45 days
* **Observation:** Verify whether drift_monitoring.enabled is active in deployment config. [EV-03C FAIL] AI operational control gap: drift_monitoring.enabled is not true; human_approval_required is not true.
* **Recommendation:** Add automated data/concept drift telemetry and accuracy degradation alerts alongside SIEM monitoring.

### FND-014 — Control Implementation Gap: Operator Proficiency & Human Oversight Context (NIST-MAP-3.4)
* **Severity:** `HIGH` | **Source:** `assessment_gap` | **Controls:** NIST-MAP-3.4
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 45 days
* **Observation:** Analysts lack calibrated uncertainty intervals in the triage interface.
* **Recommendation:** Audit operator workflows and explainability cues supporting human-in-the-loop review.

### FND-017 — Control Implementation Gap: Adversarial & Data Poisoning Security Evaluation (NIST-MEA-2.7)
* **Severity:** `HIGH` | **Source:** `assessment_gap` | **Controls:** NIST-MEA-2.7
* **Owner:** Lead ML Engineer | **Target Remediation:** 45 days
* **Observation:** OWASP ML Top 10 testing missing from CI/CD validation.
* **Recommendation:** Complement OWASP ASVS checks with adversarial ML robustness testing per OWASP ML Top 10.

### FND-018 — Control Implementation Gap: Subgroup Error & Bias Evaluation (NIST-MEA-2.11)
* **Severity:** `HIGH` | **Source:** `assessment_gap` | **Controls:** NIST-MEA-2.11
* **Owner:** Lead ML Engineer | **Target Remediation:** 45 days
* **Observation:** Net-new AI gap; biome-level false-negative disparity unknown.
* **Recommendation:** Require slice-based error disparity metrics across operational regimes (e.g., sensor modes, geographies).

### FND-020 — Technical Evidence Contradiction: Fail-Safe Deactivation & Fallback Mechanisms (NIST-MAN-2.2)
* **Severity:** `HIGH` | **Source:** `evidence_contradiction` | **Controls:** NIST-MAN-2.2
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 45 days
* **Observation:** Control only partially implemented. [EV-03C FAIL] AI operational control gap: drift_monitoring.enabled is not true; human_approval_required is not true.
* **Recommendation:** Require tested model bypass/deactivation controls and deterministic fallback paths.

### FND-021 — Technical Evidence Contradiction: Post-Deployment Drift & Incident Monitoring (NIST-MAN-4.1)
* **Severity:** `HIGH` | **Source:** `evidence_contradiction` | **Controls:** NIST-MAN-4.1
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 45 days
* **Observation:** Consistent with disabled drift_monitoring in pipeline_config.yaml. [EV-03C FAIL] AI operational control gap: drift_monitoring.enabled is not true; human_approval_required is not true.
* **Recommendation:** Feed model drift alerts and operator override rates into centralized monitoring dashboards.

### FND-005 — Control Implementation Gap: AI-Specific Risk Assessment Process (AIMS-RSK-01)
* **Severity:** `MEDIUM` | **Source:** `assessment_gap` | **Controls:** AIMS-RSK-01
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 60 days
* **Observation:** Risk assessment template lacks ML-specific threat taxonomy.
* **Recommendation:** Append an AI Threat & Failure-Mode Risk Catalog to the ICAB-RSK-01 risk assessment template.

### FND-008 — Control Implementation Gap: Data Preparation, Labeling & Poisoning Prevention (AIMS-DAT-02)
* **Severity:** `MEDIUM` | **Source:** `assessment_gap` | **Controls:** AIMS-DAT-02
* **Owner:** Supply Chain Security Lead | **Target Remediation:** 60 days
* **Observation:** No documented anti-poisoning review for synthetic smoke augmentation batches.
* **Recommendation:** Add cryptographic dataset checksums and annotation QA sampling checks to ICAB-DAT-03 audit workpapers.

### FND-015 — Control Implementation Gap: Mission, Safety & Stakeholder Impact Characterization (NIST-MAP-5.1)
* **Severity:** `MEDIUM` | **Source:** `assessment_gap` | **Controls:** NIST-MAP-5.1
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 60 days
* **Observation:** Maps to missing AI System Impact Assessment (AIMS-RSK-02).
* **Recommendation:** Add mission-impact and human-safety dimensions to the ICAB-RSK-01 impact scoring rubric.

### FND-016 — Control Implementation Gap: Reliability, Accuracy & Out-of-Distribution Testing (NIST-MEA-2.5)
* **Severity:** `MEDIUM` | **Source:** `assessment_gap` | **Controls:** NIST-MEA-2.5
* **Owner:** Lead ML Engineer | **Target Remediation:** 60 days
* **Observation:** Out-of-distribution testing partial for next-generation satellite sensors.
* **Recommendation:** Add out-of-distribution and noise-injection validation evidence to pre-deployment audit criteria.

### FND-019 — Control Implementation Gap: Prioritized AI Risk Treatment & Residual Acceptance (NIST-MAN-1.3)
* **Severity:** `MEDIUM` | **Source:** `assessment_gap` | **Controls:** NIST-MAN-1.3
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 60 days
* **Observation:** Control only partially implemented.
* **Recommendation:** Reuse ICAB-RSK-02 governance sign-off workflow for AI residual risks.

### FND-001 — Control Implementation Gap: Risk Treatment & Residual Risk Sign-Off (ICAB-RSK-02)
* **Severity:** `LOW` | **Source:** `assessment_gap` | **Controls:** ICAB-RSK-02
* **Owner:** Risk & Compliance Manager | **Target Remediation:** 90 days
* **Observation:** Residual risk acceptance lacks formal sign-off for AI operational drift.
* **Recommendation:** Reuse ICAB-RSK-02 governance sign-off workflow for AI residual risks.

### FND-003 — Control Implementation Gap: AI Policy & Governance Objectives (AIMS-GOV-01)
* **Severity:** `LOW` | **Source:** `assessment_gap` | **Controls:** AIMS-GOV-01
* **Owner:** AI & Security Governance Lead | **Target Remediation:** 90 days
* **Observation:** Not yet formally incorporated into the corporate Information Security Policy.
* **Recommendation:** Add an AI Governance Addendum to ICAB-GOV-01 covering acceptable AI use, risk appetite, and FAICP principles.

### FND-007 — Control Implementation Gap: AI Verification, Validation & Robustness Testing (AIMS-LIF-02)
* **Severity:** `LOW` | **Source:** `assessment_gap` | **Controls:** AIMS-LIF-02
* **Owner:** Platform & Security Engineering Lead | **Target Remediation:** 90 days
* **Observation:** Cloud-occlusion stress testing performed; adversarial evasion tests missing.
* **Recommendation:** Pair CI/CD security scans with standardized ML robustness and adversarial test suites prior to deployment.

### FND-012 — Control Implementation Gap: AI Incident Reporting & Corrective Action (AIMS-MON-03)
* **Severity:** `LOW` | **Source:** `assessment_gap` | **Controls:** AIMS-MON-03
* **Owner:** Platform & Security Engineering Lead | **Target Remediation:** 90 days
* **Observation:** AI incident annex drafted but untested.
* **Recommendation:** Add an AI Incident Annex to ICAB-MON-03 defining triggers for model rollback, isolation, and space program notification.

### FND-013 — Control Implementation Gap: Risk-Tiered AI Review & Approval Processes (NIST-GOV-1.3)
* **Severity:** `LOW` | **Source:** `assessment_gap` | **Controls:** NIST-GOV-1.3
* **Owner:** AI & Security Governance Lead | **Target Remediation:** 90 days
* **Observation:** Release checklist does not escalate high-tier AI changes separately.
* **Recommendation:** Tie release approval boards in ICAB-ENG-04 to a 3-tier AI criticality classification.


---

## 6. ISO 31000 Risk Register (Inherent vs. Residual Risk)

| Risk ID | Risk Scenario | Domain | Inherent (L×I) | Control Eff. | Residual Score | Risk Level |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: |
| RSK-02 | Uncontrolled Autonomous Decisions Without Human Oversight | Human Oversight & Safety | 20 (4×5) | 12.2% | **18.17** | `CRITICAL` |
| RSK-01 | Training Data Poisoning & Unverified Dataset Provenance | Data & AI Supply Chain | 20 (4×5) | 53.7% | **11.94** | `HIGH` |
| RSK-03 | Silent Model Drift & Sensor Distribution Degradation | Operational Resilience | 16 (4×4) | 35.6% | **11.73** | `HIGH` |
| RSK-06 | Insufficient Inference Logging & Forensic Blind Spots | Auditability & Incident Response | 12 (3×4) | 44.4% | **8.0** | `MEDIUM` |
| RSK-07 | Undocumented Model Limitations & Operational Misuse | Transparency & Governance | 12 (3×4) | 67.5% | **5.92** | `MEDIUM` |
| RSK-05 | Opaque Third-Party AI Components & Missing AI-BOM Traceability | Supply Chain Assurance | 16 (4×4) | 85.0% | **5.8** | `MEDIUM` |
| RSK-08 | Unclear AI Risk Accountability & Unapproved Residual Risk | Governance & Risk Management | 12 (3×4) | 70.8% | **5.63** | `MEDIUM` |
| RSK-04 | Unencrypted Mission Datasets & Excessive Access Exposure | Data Protection & IAM | 15 (3×5) | 90.0% | **4.87** | `LOW` |

---

## 7. Prioritized Remediation Roadmap

### Immediate (0–30 Days)
* **FND-002** (`CRITICAL`) — Technical Evidence Contradiction: Centralized Audit Logging & Log Retention (ICAB-MON-01) *(Owner: Platform & Security Engineering Lead)*
* **FND-009** (`CRITICAL`) — Technical Evidence Contradiction: Human Oversight & Override Mechanisms (AIMS-HUM-01) *(Owner: Lead ML Engineer)*
* **FND-010** (`CRITICAL`) — Technical Evidence Contradiction: AI Inference Logging & Decision Traceability (AIMS-MON-01) *(Owner: Platform & Security Engineering Lead)*

### Short-Term (31–60 Days)
* **FND-004** (`HIGH`) — Control Implementation Gap: AI Competence & Responsible Engineering Training (AIMS-GOV-03) *(Owner: AI & Security Governance Lead)*
* **FND-006** (`HIGH`) — Control Implementation Gap: AI System Impact Assessment (AIMS-RSK-02) *(Owner: Risk & Compliance Manager)*
* **FND-011** (`HIGH`) — Technical Evidence Contradiction: Continuous Model Performance & Drift Monitoring (AIMS-MON-02) *(Owner: Platform & Security Engineering Lead)*
* **FND-014** (`HIGH`) — Control Implementation Gap: Operator Proficiency & Human Oversight Context (NIST-MAP-3.4) *(Owner: Risk & Compliance Manager)*
* **FND-017** (`HIGH`) — Control Implementation Gap: Adversarial & Data Poisoning Security Evaluation (NIST-MEA-2.7) *(Owner: Lead ML Engineer)*
* **FND-018** (`HIGH`) — Control Implementation Gap: Subgroup Error & Bias Evaluation (NIST-MEA-2.11) *(Owner: Lead ML Engineer)*
* **FND-020** (`HIGH`) — Technical Evidence Contradiction: Fail-Safe Deactivation & Fallback Mechanisms (NIST-MAN-2.2) *(Owner: Risk & Compliance Manager)*
* **FND-021** (`HIGH`) — Technical Evidence Contradiction: Post-Deployment Drift & Incident Monitoring (NIST-MAN-4.1) *(Owner: Risk & Compliance Manager)*
* **FND-005** (`MEDIUM`) — Control Implementation Gap: AI-Specific Risk Assessment Process (AIMS-RSK-01) *(Owner: Risk & Compliance Manager)*
* **FND-008** (`MEDIUM`) — Control Implementation Gap: Data Preparation, Labeling & Poisoning Prevention (AIMS-DAT-02) *(Owner: Supply Chain Security Lead)*
* **FND-015** (`MEDIUM`) — Control Implementation Gap: Mission, Safety & Stakeholder Impact Characterization (NIST-MAP-5.1) *(Owner: Risk & Compliance Manager)*
* **FND-016** (`MEDIUM`) — Control Implementation Gap: Reliability, Accuracy & Out-of-Distribution Testing (NIST-MEA-2.5) *(Owner: Lead ML Engineer)*
* **FND-019** (`MEDIUM`) — Control Implementation Gap: Prioritized AI Risk Treatment & Residual Acceptance (NIST-MAN-1.3) *(Owner: Risk & Compliance Manager)*

### Medium-Term (61–90 Days)
* **FND-001** (`LOW`) — Control Implementation Gap: Risk Treatment & Residual Risk Sign-Off (ICAB-RSK-02) *(Owner: Risk & Compliance Manager)*
* **FND-003** (`LOW`) — Control Implementation Gap: AI Policy & Governance Objectives (AIMS-GOV-01) *(Owner: AI & Security Governance Lead)*
* **FND-007** (`LOW`) — Control Implementation Gap: AI Verification, Validation & Robustness Testing (AIMS-LIF-02) *(Owner: Platform & Security Engineering Lead)*
* **FND-012** (`LOW`) — Control Implementation Gap: AI Incident Reporting & Corrective Action (AIMS-MON-03) *(Owner: Platform & Security Engineering Lead)*
* **FND-013** (`LOW`) — Control Implementation Gap: Risk-Tiered AI Review & Approval Processes (NIST-GOV-1.3) *(Owner: AI & Security Governance Lead)*
