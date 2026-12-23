<div align="center">

# 🛡️ NetGuardian

### Lightweight Device & Anomaly Monitoring

A local cybersecurity monitoring application for device discovery, traffic analysis, machine-learning-assisted anomaly detection and incident investigation.

![Version](https://img.shields.io/badge/version-2.0-0F766E?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.12-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web_Dashboard-000000?style=flat-square&logo=flask)
![Scapy](https://img.shields.io/badge/Scapy-Packet_Metadata-2563EB?style=flat-square)
![Machine Learning](https://img.shields.io/badge/ML-Isolation_Forest-F59E0B?style=flat-square)
![SQLite](https://img.shields.io/badge/SQLite-Local_Storage-003B57?style=flat-square&logo=sqlite)
![Windows](https://img.shields.io/badge/platform-Windows-0078D4?style=flat-square)

**[Features](#features) · [Architecture](#system-architecture) · [Quick Start](#quick-start-windows) · [Testing](#testing--validation) · [Team](#project-team)**

</div>

---

## Overview

NetGuardian helps administrators understand the activity visible on a small, authorised local network. It discovers connected devices, maintains device histories, learns traffic baselines and highlights observations that deserve investigation. An authenticated browser dashboard brings the evidence, traffic visualisations and suggested mitigation steps together.

The project is designed as a lightweight, locally hosted academic prototype for home networks, computer laboratories and small organisations. It evolved from the team's original NetSentry implementation into NetGuardian 2.0.

### Why NetGuardian?

- **Visibility:** Identify recently observed devices and retain a history of known endpoints.
- **Context:** Explore traffic trends for a selected device, including its last 24 clock-hour buckets.
- **Detection:** Combine explainable rules with per-device machine learning to identify unusual behaviour.
- **Investigation:** Review incident evidence, IP indicator matches and recommended mitigation actions.
- **Privacy:** Store selected network metadata locally and avoid retaining application payloads.

## Features

| Module | Capabilities |
| :--- | :--- |
| **Device discovery** | Local ARP discovery, ARP cache and observed source traffic; MAC/IP inventory and available hostname/vendor clues |
| **Device identity** | Offline OUI lookup, available mDNS names and selected DHCP request fingerprints |
| **Traffic monitoring** | Byte and packet counts, protocol summaries and historical traffic trends |
| **Hourly Traffic** | Per-device graphs and data tables, observed bytes or packets, peak hour and observation coverage |
| **Anomaly detection** | New devices, quiet-hours activity, traffic-volume outliers, IP/MAC conflicts and possible port scans |
| **Machine learning** | Device-specific Isolation Forest models, baseline readiness and anomaly scores |
| **Attack Intelligence** | Incident categories, severity, source/destination evidence, risk explanations and mitigation guidance |
| **Threat indicators** | Local analyst-maintained IPv4 indicator list and observed destination matches |
| **Dashboard** | Authentication, configurable monitoring, logical network visualisation, trusted devices and acknowledged alerts |
| **Reporting** | Downloadable CSV/PDF incident reports, optional email and Discord notifications |
| **Deployment** | One-click Windows launcher and a clearly labelled offline synthetic demonstration |

## System Architecture

```mermaid
flowchart TD
    A["Authorised local IPv4 network"] --> B["Device discovery and packet metadata"]
    B --> C["Interval validation and feature extraction"]
    C --> D["Rule-based detection"]
    C --> E["Isolation Forest"]
    C --> F[("SQLite database")]
    D --> F
    E --> F
    D --> G["Optional email and Discord alerts"]
    E --> G
    F --> H["Authenticated Flask dashboard"]
    H --> I["Device inventory and hourly graphs"]
    H --> J["Attack Intelligence and incident review"]
    H --> K["CSV and PDF exports"]
```

The scanner and dashboard run as separate local processes. SQLite provides persistent storage for their shared observations and review decisions. The dashboard uses WebSocket updates with HTTP polling as a fallback.

## Detection & Incident Analysis

The detector records an advisory observation when a rule or model condition is met. Every observation should be reviewed in context before deciding whether it represents a security incident.

| Observation | Detection basis | Recommended review |
| :--- | :--- | :--- |
| New device | Newly observed MAC address | Verify the device and its owner |
| Quiet-hours activity | An untrusted device observed during configured hours | Check maintenance and usage schedules |
| Traffic-volume anomaly | Volume exceeds a robust median/MAD-based threshold | Review downloads, backups and updates |
| ML behaviour anomaly | An unusual pattern relative to the device's learned baseline | Inspect traffic features and recent behaviour |
| IP/MAC conflict | More than one fresh MAC address associated with the same IPv4 address | Check DHCP leases, duplicate addresses and possible spoofing |
| Possible port scan | Unusual destination-port diversity and packet count for one target | Verify authorised diagnostic activity and relevant logs |
| Threat-indicator match | Observed destination IP matches an active local indicator | Validate the indicator source, freshness and endpoint context |

The Attack Intelligence view groups these observations, displays recorded evidence and provides case-specific guidance. The local indicator list requires manually supplied addresses from trustworthy sources. NetGuardian does not automatically verify remote IP reputation or block connections.

## Hourly Traffic Analysis

Select a device from the **Hourly Traffic** tab, or use the **Traffic graph** button beside an inventory entry.

The dashboard presents:

- The previous 23 local clock hours and the current partial hour.
- Observed byte and packet totals for the selected MAC address.
- Peak traffic hour and number of hours with valid observations.
- An expandable table with timestamps, values and valid sample counts.
- Distinct markers for observed hours, the current partial hour and missing data.

The graph reflects traffic from the observed sending device. It is not a complete measurement of a person's internet usage or download volume. A missing hour represents an absence of valid samples, not zero traffic.

See the [Hourly Traffic Guide](HOURLY_TRAFFIC_GUIDE.md) for the implementation, upgrade instructions and validation details.

## Machine Learning

NetGuardian's live anomaly detector uses **Isolation Forest**, an unsupervised learning method that identifies observations that differ from a device's historical traffic patterns.

Each valid observation supplies four features:

1. Bytes transferred.
2. Packet count.
3. Number of distinct destinations.
4. Local hour of day.

Models use a configurable minimum history of 50 valid samples by default, with at least 10 nonempty observations. Readiness is displayed in the dashboard during baseline collection. Models are refreshed periodically, and irregular-duration samples are excluded from training and scoring.

The model score indicates unusual behaviour rather than a probability of compromise. Routine downloads and software updates may legitimately trigger an anomaly.

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| Frontend | HTML5, CSS3, JavaScript, SVG charts |
| Backend | Python, Flask, Flask-Sock |
| Network monitoring | Scapy, Npcap, psutil |
| Device identity | ARP, offline OUI data, Zeroconf/mDNS, selected DHCP metadata |
| Machine learning | scikit-learn, NumPy |
| Data storage | SQLite, JSON configuration |
| Reports & notifications | ReportLab, Python CSV, SMTP, Discord webhooks |

## Quick Start (Windows)

### Prerequisites

- Windows computer with administrator access for authorised packet capture.
- [Python 3.12](https://www.python.org/downloads/) with the Python launcher.
- [Npcap](https://npcap.com/) for live packet capture.
- Internet access during initial dependency installation.

### 1. Get the project

Clone the repository and enter the project directory in Git Bash:

```bash
git clone https://github.com/adarshvardhansingh12/Net_sentry.git
cd Net_sentry/network_monitor
```

Alternatively, download the repository ZIP from GitHub and extract it into a normal writable folder.

### 2. Install dependencies

In File Explorer, double-click `setup.bat` once. This creates the local Python virtual environment and installs the requirements.

Alternatively, from Windows PowerShell inside the project directory:

```powershell
cmd.exe /c .\setup.bat
```

### 3. Launch NetGuardian

**For live monitoring:** Double-click `START NETGUARDIAN.bat`, approve the Windows permission prompt and confirm that you are authorised to monitor the network. The launcher starts the scanner and dashboard and opens the local page.

**For a demonstration without packet capture:** Close existing scanner/dashboard processes and double-click `start_demo.bat`. The demo uses fictional devices and generated telemetry, which is explicitly labelled.

Open the dashboard at:

> **http://127.0.0.1:5000**

- Username: `admin`
- Password: use the password printed in the dashboard terminal or stored locally in `data/dashboard_password.txt`.

Keep the relevant processes running during use. To stop monitoring, press Ctrl+C in the scanner and dashboard terminals.

### Troubleshooting

| Symptom | Suggested check |
| :--- | :--- |
| No devices or traffic appear | Confirm Npcap is installed and capture permissions are granted. In Detection settings, choose the real Wi-Fi/Ethernet adapter rather than a VPN or virtual adapter. Restart the scanner after saving. |
| ML status shows learning | Allow the device to collect enough valid interval samples. Check capture and observation counts. |
| Dashboard does not open | Confirm the dashboard process is running and port 5000 is available. |
| PowerShell cannot execute a batch file directly | Use `cmd.exe /c .\setup.bat` or the corresponding launcher, or double-click in File Explorer. |

## Optional Notifications

After setup, use `configure_notifications.bat` to configure Gmail SMTP and/or a Discord webhook. The configuration utility saves credentials locally and sends a labelled synthetic connectivity check.

Only use accounts and private channels you control. Default dispatched notices contain the observation category and severity, with details available in the local dashboard. Never publish the generated notification configuration, credentials or webhook URL.

## Testing & Validation

Run the automated suite in your configured Windows environment by double-clicking `run_tests.bat`, or run:

```powershell
cmd.exe /c .\run_tests.bat
```

### Recorded release checks

| Release / check | Passed | Skipped | Failed |
| :--- | ---: | ---: | ---: |
| Earlier Attack Intelligence suite | 44 | 0 | 0 |
| Hourly Traffic release suite | 38 | 12 | 0 |
| Hourly database subset (included in the latest suite) | 4 | 0 | 0 |

The latest archived run discovered 50 checks. Twelve were skipped because Flask or Scapy dependencies were unavailable in that test environment. Compilation and selected frontend logic checks passed. Full browser rendering and real network coverage still require target-environment validation.

### Synthetic ML benchmark

The recorded benchmark used 500 generated normal samples for training and a separate holdout of 200 normal and 100 anomalous samples.

| Model | Accuracy | Precision | Recall | False positive rate |
| :--- | ---: | ---: | ---: | ---: |
| Isolation Forest (live model) | 82.3% | 88.5% | 54.0% | 3.5% |
| One-Class SVM (offline comparison) | 94.7% | 86.2% | 100.0% | 8.0% |

These figures describe the generated dataset only. They do not establish production security effectiveness or real-world attack detection accuracy. One-Class SVM is a benchmark comparison and is not used by the live scanner.

Supporting evidence: [Test report](TEST_REPORT.md) · [Earlier test log](TEST_RUN.txt) · [Latest test log](HOURLY_TRAFFIC_TEST_RUN.txt) · [Benchmark results](benchmark_results.json)

## Project Structure

```text
network_monitor/
├── scanner/
│   ├── main.py                    # Monitoring pipeline
│   ├── scanner.py                 # Device discovery
│   ├── traffic_monitor.py         # Packet metadata collection
│   ├── detector.py                # Rule-based detection
│   ├── ml_detector.py             # Isolation Forest
│   ├── identity.py                # Device identity enrichment
│   ├── incident_intelligence.py   # Incident context and guidance
│   ├── db.py                      # SQLite persistence
│   ├── settings.py                # Validated configuration
│   └── alerts.py                  # Optional notifications
├── dashboard/
│   ├── app.py                     # Authenticated Flask APIs
│   └── templates/index.html       # Browser dashboard
├── tests/                         # Automated tests and benchmark
├── legacy_optional/               # Archived experimental modules
├── demo.py                        # Synthetic demonstration
├── setup.bat
├── START NETGUARDIAN.bat
├── run_tests.bat
├── requirements.txt
├── .gitignore
└── README.md
```

Runtime data is created locally after installation. Archived experimental modules are kept separately and are not enabled in the active monitoring pipeline.

## Scope & Limitations

- NetGuardian observes IPv4 metadata visible at its selected capture interface. Switches, Wi-Fi isolation, VLANs and sleeping devices can limit coverage.
- The topology view is a logical summary of observed endpoints rather than a verified physical network map.
- Attack labels and threat-indicator matches require investigation. The application does not automatically block traffic, quarantine endpoints or change firewall rules.
- Application payloads are not retained; device identifiers and local logs still require appropriate protection.
- The dashboard is a loopback-only, single-user prototype with Basic authentication. Do not expose port 5000 to the public internet.

## Future Scope

- Adapter selection with capture-health diagnostics.
- Longer historical ranges and side-by-side device traffic comparison.
- More representative labelled evaluations of anomaly detection and false positives.
- Trusted threat-feed integration with indicator expiry and provenance.
- IPv6 support and authorised gateway-based telemetry for improved visibility.
- Role-based access, encrypted transport and stronger audit capabilities for shared deployments.

## Project Team

Developed as an academic cybersecurity project at the Model Institute of Engineering and Technology (MIET), Jammu.

| Member | Contribution |
| :--- | :--- |
| **Adarshvardhan Singh** | Team leader · Network scanning and device discovery |
| **Arhnat Dev Singh** | Anomaly detection and detection logic |
| **Lincy Pandit** | Dashboard development and visualisation |
| **Shavita Raina** | Testing and validation |

## Documentation

- [One-click Windows start](ONE_CLICK_START.md)
- [Attack Intelligence guide](ATTACK_INTELLIGENCE_GUIDE.md)
- [Hourly Traffic guide](HOURLY_TRAFFIC_GUIDE.md)
- [Testing and validation report](TEST_REPORT.md)

---

<div align="center">

**NetGuardian — Understand your network. Investigate unusual activity.**

*For academic and authorised defensive monitoring purposes only.*

</div>
