# NetGuardian 2.0 – Test and validation report

## Executed checks for the Attack Intelligence update

- **Automated suite: 44 tests passed, 0 failed, 0 skipped.** The suite covers database migration, existing scanner behaviour, structured incidents, threat-indicator lifecycle and matching, port-scan threshold handling, packet-header port collection, authenticated dashboard APIs, CSRF protection, CSV/PDF exports and existing identity/notification behaviour. Full output is in `TEST_RUN.txt`.
- **Python compilation:** all scanner, dashboard, demo and test Python files compiled successfully with `py_compile`.
- **Dashboard JavaScript syntax:** checked successfully with Node.js 22.16.0. HTML IDs were checked for duplicates; none were found.
- **Demo smoke test:** synthetic demo started, the dashboard returned HTTP 200, and the authenticated `/api/attack-intelligence` endpoint returned seven synthetic event types, one active test indicator and one observed match; CSV and PDF incident exports were generated successfully.
- Validation environment: Python 3.13.5, Flask 3.1.3, Scapy 2.8.0, scikit-learn 1.8.0, NumPy 2.3.5 and ReportLab 4.4.9.

These checks validate application logic and a synthetic local demo. They do **not** establish real-world attack-detection accuracy.

## Synthetic holdout model comparison (previously executed)

Fixed seed 2026; 500 generated normal training readings; separate 300 test readings (200 normal, 50 high volume, 50 many destinations). No real packets or labelled intrusions. Isolation Forest uses the runtime model parameters. One-Class SVM is an offline comparison, not the live detector. Timing covers model fit and batch prediction, not scanner throughput.

| Model | TN | FP | FN | TP | Accuracy | Precision | Recall | FPR | Fit | Batch predict |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Isolation Forest | 193 | 7 | 46 | 54 | 82.3% | 88.5% | 54.0% | 3.5% | 0.1219 s | 0.0088 s |
| One-Class SVM (comparison only) | 184 | 16 | 0 | 100 | 94.7% | 86.2% | 100.0% | 8.0% | 0.0036 s | 0.0008 s |

Reproduce: `python tests/benchmark.py`. Exact results: `benchmark_results.json`. The Isolation Forest missed 46 of 100 synthetic anomalies; it requires further calibration on representative data. Real-world accuracy is unknown.

## Windows / authorized-LAN acceptance checklist – still required

| Test | Expected outcome | Actual result |
|---|---|---|
| Install dependencies on the target Windows PC | All packages install | Pending on user's PC |
| Start synthetic demo and open dashboard | Synthetic mode label, devices, charts and sample incidents | Demo smoke-tested in validation environment; target Windows browser pending |
| Invalid password and missing request header | HTTP 401 and 403 | Automated tests passed |
| Authorized live capture with Npcap | Capture running; packets appear when visible | Pending on user's PC |
| Adapter and subnet selection | Correct local subnet | Pending on user's PC |
| Port-scan heuristic in an authorized lab | Controlled test creates a possible port-scan incident | Packet-header collection and incident logic unit-tested; live lab test pending |
| Add a known test IOC and generate a matching packet | Threat-indicator match includes source/destination metadata | Matching logic unit-tested; live lab test pending |
| Compare device discovery to known active devices | Record discovered/expected and explain misses | Pending on user's PC |
| Stop scanner | Heartbeat becomes inactive | Pending on user's PC |
| Normal browsing/download | Review false alerts and tune thresholds | Pending on user's PC |
| ML warmup | No predictions before valid baseline | Automated test passed |
| Trust/untrust and acknowledge | Persist after refresh | Existing automated tests passed; target Windows UI confirmation pending |
| CSV/PDF export | Open files; check incident fields and mitigations | Automated tests passed; target Windows confirmation pending |
| Settings save and restart | Valid configuration persists; invalid input rejected | Automated tests passed; target Windows confirmation pending |
| Performance | Record scan latency, CPU, memory and capture visibility | Pending on user's PC |

Run live tests only on a network you own or are explicitly authorized to monitor. Record actual hardware, adapter, dates and results before submission. No live network results have been fabricated.
