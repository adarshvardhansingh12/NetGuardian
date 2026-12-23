# NetGuardian: Lightweight Device & Anomaly Monitoring — v2.0

Updated academic prototype based on the supplied `Net_sentry-main (1).zip` source archive. The original Flask dashboard design is retained, with new monitoring controls. This is not a production IDS or a certified commercial security product. Use only on networks you own or are authorized to monitor.

## Quick start (Windows)
1. Extract the ZIP into a regular writable folder, e.g. `Documents\NetGuardian_2.0` (do not run inside the ZIP).
2. Install 64-bit Python 3.12 from https://www.python.org/downloads/ and enable the Python launcher. Run `setup.bat` once. Internet is needed for dependency installation.
3. For a no-capture presentation, double-click `start_demo.bat`. It uses a separate temporary database and synthetic telemetry; it does not scan your network. Open http://127.0.0.1:5000. Username: `admin`. Copy the generated password from the terminal. The default password is randomly generated on first launch and saved locally in `data/dashboard_password.txt` (never submit this file). Demo mode is explicitly labelled; it is not evidence of live accuracy.
4. For live monitoring, close the demo. Install Npcap from https://npcap.com/ (enable WinPcap-compatible mode if required). Open `start_scanner.bat` as Administrator and confirm authorization. In another ordinary terminal run `start_dashboard.bat`. Open the same local URL and log in. Keep both terminals running. The dashboard can be launched first to configure the interface.
5. Open Detection settings if the wrong adapter/subnet is selected. Use the exact Windows adapter name shown by `Get-NetAdapter` / `Get-NetIPConfiguration` or leave it blank for default-route detection. The optional IPv4 CIDR must be within the selected local interface network (maximum 4096 addresses). Restart scanner after changes. Turn off active scanning or capture if not authorized.
6. Run `run_tests.bat`. Save the actual output for your submission. Also perform the checklist in `TEST_REPORT.md` with the live network on your machine.

Equivalent PowerShell commands from the extracted root (no activation required):
```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe demo.py
# For live, stop demo; use two terminals:
.\.venv\Scripts\python.exe scanner\main.py
.\.venv\Scripts\python.exe dashboard\app.py
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe tests\benchmark.py
```

## Functionality
- ARP cache, authorized local active ARP and observed IPv4 source metadata merged by MAC; recent observations distinguished from historical/cache-only inventory. Not recently observed does not mean proven offline. OUI identification uses the original limited offline manufacturer table; hostnames may be unresolved. No external MAC lookup is used by default.
- Scanner heartbeat, capture status, SQLite WAL, time-limited historical retention, detection configuration, and extended CSV/PDF incident exports.
- Attack Intelligence dashboard with incident-category graph, detailed incident inspection, source/destination IP and port metadata, severity/confidence notes, mitigation guidance and a local threat-indicator IP list.
- Rule checks: newly observed devices, quiet hours, robust median/MAD traffic spike threshold, same-cycle conflicting IP/MAC observations, and a per-interval TCP/UDP destination-port-diversity heuristic for possible port scans. Persistent alert cooldowns apply. A port-scan label is heuristic, not proof of malicious intent.
- Isolation Forest: 50 valid per-device intervals by default, with at least 10 nonempty samples; only captured sending devices have valid readings. Uneven-duration readings are excluded from model training and prediction. Cached models retrain periodically, contamination 5% (tunable in code; not a measured attack frequency). ML readiness and sample counts appear on the dashboard. No fake model results when history is insufficient. One-Class SVM is included in the offline comparison benchmark, not the live detector.
- Basic authentication for all dashboard routes, randomly generated password, same-origin mutation protection header, loopback-only binding. This is a single-user local development deployment; no TLS or enterprise RBAC. Do not expose port 5000 to the internet. Restart the browser or clear its HTTP-auth credentials to log out. Set `NETGUARDIAN_PASSWORD` to override the generated password.
- Logical topology: observed endpoints around monitor, capped at 12 for readability; not a physical network topology or router map. Historical graph shows observed source bytes/second, not whole-network bandwidth. Protocol labels are inferred from port numbers, not decrypted content. Chart is offline, without external JS dependencies.
- Optional email/Discord notifications: set environment variables `NETGUARDIAN_SMTP_USER`, `NETGUARDIAN_SMTP_PASSWORD`, `NETGUARDIAN_ALERT_RECIPIENT`, `NETGUARDIAN_DISCORD_WEBHOOK` in the scanner terminal. No credentials are shipped. These integrations have not been live-tested; do not send sensitive telemetry to external services without authorization.

## Attack Intelligence use
1. Open the **Attack Intelligence** tab. The chart is built from incidents actually stored in the local database.
2. Add an IP indicator only when you have a trustworthy source (for example, a verified CERT or internal security advisory). Record the source and a note.
3. The scanner compares observed IPv4 packet destination addresses against active indicators (IPv6 capture is not implemented). A match creates an incident with the source device/IP, destination IP, port and protocol where those fields are available.
4. Select **Inspect** to review evidence, risk and mitigation guidance. Confirm events using DHCP, firewall, endpoint and network-device records before taking action.
5. The port-scan heuristic defaults to 20 unique destination ports and 25 packets to one target in one scan interval. Tune `port_scan_unique_ports` and `port_scan_min_packets` in Detection settings if required.

## Important limits
This prototype observes only the network traffic visible to its interface (often only local traffic and broadcasts on switched Wi-Fi/Ethernet). Client isolation, sleeping devices, VLANs, Npcap permissions and adapter selection can limit discovery. It does not intercept encrypted content, monitor remote networks, block attacks or prove that a device is malicious. The source-based traffic attribution is not full bidirectional flow accounting. Active scan can only cover the selected private IPv4 LAN; IPv6 discovery is not implemented. The original archived application-specific experimental detectors are not enabled by this release. The port-scan heuristic sees only traffic visible to the selected capture interface and may miss scans or flag authorized diagnostic tools. Threat indicators are manually supplied and are not independently reputation-checked. See `legacy_optional/README.md`. DHCP fingerprinting and actual packet payload inspection are not implemented here. No commercial or real-world detection accuracy is claimed.

## Files
- `scanner/main.py` monitoring pipeline; `scanner/scanner.py` discovery; `scanner/traffic_monitor.py` metadata capture.
- `scanner/db.py` storage and migration; `scanner/detector.py` rules; `scanner/ml_detector.py` Isolation Forest; `scanner/settings.py` validation and persistence.
- `dashboard/app.py` protected APIs, incident enrichment, local threat-indicator management and report exports; `dashboard/templates/index.html` UI.
- `scanner/incident_intelligence.py` incident taxonomy, confidence notes and mitigation catalogue.
- `ATTACK_INTELLIGENCE_GUIDE.md` guide to adding indicators, interpreting events and investigating incidents.
- `demo.py`, launchers, automated tests, actual test log, synthetic benchmark JSON and test report.

No original database, private network addresses from your screenshots, cached bytecode or passwords are bundled. Runtime data is created locally. If migrating an older database, back it up first; old observations without validated capture are excluded from model training. Keep this ZIP as source, not as proof of successful Windows testing.

## Hourly device traffic update
Open **Hourly Traffic** or click **Traffic graph** next to any device. View 24 local clock-hour buckets of observed source traffic and packets, with current-hour and no-data markers, peak hour and an hourly table. See [HOURLY_TRAFFIC_GUIDE.md](HOURLY_TRAFFIC_GUIDE.md) for upgrade instructions, limitations and latest test status.
