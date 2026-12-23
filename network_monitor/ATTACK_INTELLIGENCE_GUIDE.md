# NetGuardian – Attack Intelligence & Incident Analysis

## What was added

The **Attack Intelligence** dashboard tab turns stored monitoring alerts into an incident-investigation view. It includes:

- An event/attack-category distribution chart.
- Incident counts, open incidents, high/critical severity, threat-indicator matches and active indicators.
- An incident table with source and destination IPs, severity and acknowledgement status.
- An incident inspection dialog with detection evidence, risk explanation and recommended mitigation.
- A local threat-intelligence IP list with source, severity, notes, observed-match count and deactivation.
- Extended CSV and PDF reports containing investigation fields and mitigation guidance.

## Event types currently supported

| Event type | What NetGuardian observes | Important limitation |
|---|---|---|
| Unrecognized device | A newly observed local device | A new device is not automatically unauthorized. |
| Off-hours activity | An untrusted device appears during configured quiet hours | Maintenance and scheduled tasks may explain it. |
| Traffic-volume anomaly | Bytes in one capture interval exceed the device's median/MAD threshold | Downloads, backups and updates can cause spikes. |
| ML behaviour anomaly | Isolation Forest identifies a pattern outside the device baseline | The model does not name or prove an attack family. |
| IP/MAC conflict | More than one MAC address claims the same IPv4 address in one scan cycle | Could be a duplicate IP, proxy ARP, failover or possible ARP spoofing. |
| Possible port scan | One local source contacts many destination ports on the same target in one interval | Approved inventory and diagnostic tools can trigger it. |
| Threat-indicator match | Captured packet metadata matches an active IP indicator in the local list | The match does not independently verify the indicator's reputation or prove compromise. |

## Adding a threat-indicator IP

1. Open the dashboard and select **Attack Intelligence**.
2. Under **Threat intelligence – IP indicator list**, enter an IP address.
3. Enter the source (for example, a verified CERT advisory, an internal security team or a trusted threat feed).
4. Choose a severity and add a short note/reference if useful.
5. Select **Add IP indicator**.
6. Keep the scanner running. When it captures a packet whose destination IP exactly matches an active indicator, NetGuardian creates a **Threat-intelligence indicator match** incident.
7. Select **Inspect** to review the source IP, destination IP, source MAC, ports, protocol, indicator source and mitigation guidance.

This release currently accepts IPv4 indicators only because the scanner captures IPv4 metadata; IPv6 capture is not implemented. NetGuardian does not download an external threat feed automatically in this release. Indicators must be entered by an administrator from a source they trust. This avoids silently treating stale or unverified addresses as malicious. Deactivating an indicator stops future matching but preserves existing incident history.

## Port-scan heuristic

The scanner records TCP/UDP source and destination ports from packet headers. For each local source IP and target IP, it counts unique destination ports and packets during one scan interval. The default trigger is:

- At least **20 unique destination ports**; and
- At least **25 packets** to the same target during that interval.

These values can be changed under **Detection settings**:

- `port_scan_unique_ports` (allowed range 5–200)
- `port_scan_min_packets` (allowed range 10–2000)

The rule only sees traffic visible to the selected capture interface and local subnet. It is a heuristic, not a full network IDS signature engine.

## How to investigate an incident

1. Open **Attack Intelligence** and select **Inspect** on the incident.
2. Read the classification and confidence note first.
3. Check the recorded source/destination IP, MAC, port, protocol, timestamp and evidence.
4. Compare the event with DHCP leases, router/switch records, firewall logs and endpoint-security records.
5. Follow the mitigation checklist only after confirming the event is unauthorized or harmful.
6. Acknowledge the alert after review. Acknowledgement records workflow status; it does not mean the event was harmless or fixed.

## Safety and accuracy notes

- NetGuardian is an academic monitoring prototype, not a production-certified IDS/IPS.
- It does not automatically block IPs, quarantine devices or modify firewall rules.
- No application payloads are inspected; packet capture stores header metadata only.
- It sees only traffic visible to the selected interface. Switched networks, Wi-Fi client isolation, VLANs, permissions and adapter selection can hide traffic.
- A threat-indicator match means an observed IP exactly matched an administrator-supplied entry. Always verify the indicator's source and freshness.
- A possible port scan, IP/MAC conflict, traffic spike or ML anomaly is not proof of compromise.
- Only run scanning and capture on a network you own or are explicitly authorized to monitor.
