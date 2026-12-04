# Case study: Helios Earth Observation Analytics (HEOA)

Directory: [`examples/helios_eo_analytics/`](../examples/helios_eo_analytics/)

## Scenario

Helios Earth Observation Analytics (HEOA) is a simulated contractor delivering `sentinel2-wildfire-anomaly-v2` (`v2.3.1`), an ONNX-based multi-spectral wildfire and smoke detection pipeline running in a Copernicus Sentinel-2 ground-segment environment.

The simulated engagement (`ESA-SC-AUD-2026-042`) evaluates all 52 controls across `ICAB`, `ISO_42001`, and `NIST_AI_RMF` using both the supplier's self-assessment and the three technical files in `examples/helios_eo_analytics/artifacts/`.

## Findings from the artifact checks

1. `model_card.yaml` (`EV-01`, PASS): documents intended use, cloud-cover recall limits, Sentinel-2C calibration constraints, evaluation metrics (`macro_f1: 0.914`), and the analyst review protocol.
2. `ai_bom.json` (`EV-02`, PASS): lists SHA-256 digests for model weights (`sentinel2_wildfire_v2_3_1.onnx`), Copernicus and synthetic datasets, licenses, and pinned Python dependencies.
3. `pipeline_config.yaml` (`EV-03A` PASS, `EV-03B` FAIL, `EV-03C` FAIL):
   * Encryption at rest and TLS are enabled (`EV-03A` PASS).
   * `audit_logging.retention_days` is `90` days even though HEOA claimed 365-day retention under `ICAB-MON-01` and `AIMS-MON-01` (`EV-03B` FAIL).
   * `drift_monitoring.enabled` is `false` and `human_approval_required` is `false`, contradicting HEOA's statement under `AIMS-HUM-01` that analyst approval is enforced before dispatching alerts (`EV-03C` FAIL).

## Outcome and highest residual risks

| Metric | Value |
| :--- | :--- |
| Overall Assurance Rating | Unsatisfactory |
| Overall Compliance Rate | 73.1% |
| Average Maturity | 2.83 / 5.0 |
| ICAB Compliance (by domain) | 75.0% - 100.0% |
| ISO/IEC 42001 Compliance (by domain) | 25.0% - 87.5% |
| NIST AI RMF Compliance (by domain) | 37.5% - 87.5% |

Top three entries in the ISO 31000 Risk Register:
1. `RSK-02` (18.17, CRITICAL): uncontrolled autonomous decisions without human oversight (`human_approval_required: false`, missing `AIMS-RSK-02` impact assessment, missing `NIST-MAP-3.4` operator usability context).
2. `RSK-01` (11.94, HIGH): training data poisoning and unverified dataset provenance (ad-hoc synthetic label QA, missing `NIST-MEA-2.7` adversarial tests).
3. `RSK-03` (11.73, HIGH): silent model drift and sensor distribution degradation (`drift_monitoring.enabled: false`, missing Sentinel-2C out-of-distribution validation).

## Reproducing the reports

```bash
audit-mapper audit \
  --assessment examples/helios_eo_analytics/assessment_input.yaml \
  --artifacts examples/helios_eo_analytics/artifacts \
  --out-dir examples/helios_eo_analytics/output
```

Committed output files: [`audit_report.md`](../examples/helios_eo_analytics/output/audit_report.md) and [`audit_report.html`](../examples/helios_eo_analytics/output/audit_report.html).
