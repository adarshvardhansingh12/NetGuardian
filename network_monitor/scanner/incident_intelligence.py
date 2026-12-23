"""Incident classification and response guidance for NetGuardian.

The catalogue deliberately distinguishes observations and heuristics from
confirmed attacks. A detection is evidence for investigation, not proof of
compromise.
"""

import json

PROFILES = {
    "NEW_DEVICE": {
        "title": "Unrecognized device observed",
        "category": "Device access",
        "kind": "Security observation",
        "confidence": "Low",
        "description": "A device was newly observed on the monitored local network. This can be normal (for example, a visitor or a newly connected phone) and is not by itself an attack.",
        "risk": "An unauthorized endpoint may gain access to local resources or provide an entry point for further activity.",
        "mitigation": [
            "Confirm the device owner and business purpose with the network administrator.",
            "Compare its IP and MAC address with DHCP lease and switch or access-point records.",
            "Review the device vendor, hostname and first-seen time; remember that randomized MAC addresses can obscure vendor identity.",
            "Mark it trusted only after authorization is confirmed; otherwise follow the site's device-isolation procedure."
        ],
    },
    "QUIET_HOURS": {
        "title": "Off-hours device activity",
        "category": "Policy anomaly",
        "kind": "Security observation",
        "confidence": "Low",
        "description": "An untrusted device was observed during the configured quiet-hours window.",
        "risk": "Unexpected activity may indicate a scheduled task, an unmanaged device, or access outside normal operating hours.",
        "mitigation": [
            "Check whether maintenance, backups or scheduled jobs explain the activity.",
            "Verify the device owner and compare the timestamp with the site's access policy.",
            "Review related alerts and traffic metadata for additional evidence.",
            "Escalate or restrict the device only if the activity is unauthorized."
        ],
    },
    "TRAFFIC_OUTLIER": {
        "title": "Unusual traffic-volume spike",
        "category": "Traffic anomaly",
        "kind": "Behavioural anomaly",
        "confidence": "Medium",
        "description": "A device transferred substantially more bytes in one capture interval than its learned median baseline.",
        "risk": "Could reflect a legitimate download or backup, misconfiguration, data transfer, or high-volume unwanted activity.",
        "mitigation": [
            "Check whether a download, cloud sync, backup or software update was expected.",
            "Review the source device, destination addresses, protocol and time window.",
            "Compare multiple intervals rather than acting on a single spike.",
            "If unauthorized transfer is confirmed, apply the site's endpoint or firewall response process."
        ],
    },
    "ML_ANOMALY": {
        "title": "Machine-learning behaviour anomaly",
        "category": "Behavioural anomaly",
        "kind": "ML-assisted observation",
        "confidence": "Medium",
        "description": "The Isolation Forest model marked the device's traffic metadata as different from its historical baseline. The model does not identify an attack family.",
        "risk": "A changed traffic pattern may deserve review, but new software, updates and normal usage changes can also cause anomalies.",
        "mitigation": [
            "Inspect the associated bytes, packet count and number of destinations.",
            "Compare the event with the device's normal activity and recent change history.",
            "Collect more representative baseline data and review false positives before tuning the model.",
            "Do not block or isolate a device solely because of an ML anomaly."
        ],
    },
    "IP_MAC_CONFLICT": {
        "title": "IP/MAC conflict (possible ARP spoofing)",
        "category": "Network identity",
        "kind": "Potential network attack / address conflict",
        "confidence": "Medium",
        "description": "More than one MAC address was observed claiming the same IPv4 address in a scan cycle. This may be an address conflict, proxy ARP, failover, or possible ARP spoofing; the observation alone cannot distinguish them.",
        "risk": "If malicious, traffic could be redirected or a device could impersonate another endpoint or gateway.",
        "mitigation": [
            "Check the DHCP lease table and identify which MAC address should own the IP.",
            "Verify the gateway's MAC address using trusted router or switch records.",
            "Inspect ARP tables and switch-port or wireless-client records for the conflicting devices.",
            "Enable Dynamic ARP Inspection or equivalent switch protections where supported.",
            "Only isolate a device after confirming the conflict is unauthorized."
        ],
    },
    "PORT_SCAN_SUSPECTED": {
        "title": "Possible port scan",
        "category": "Reconnaissance",
        "kind": "Potential network attack",
        "confidence": "Medium",
        "description": "A local endpoint sent traffic to many distinct TCP/UDP destination ports on the same target during one scan interval. This is a heuristic indicator of service discovery, not proof of malicious intent.",
        "risk": "Port discovery can be used to identify exposed services before exploitation, but approved inventory and diagnostic tools may do the same thing.",
        "mitigation": [
            "Confirm whether the source device is an approved scanner, administrator workstation or vulnerability-management tool.",
            "Review the target IP, destination ports, protocol and number of packets in the incident details.",
            "If unapproved, investigate the source endpoint and its running processes using your endpoint-security tools.",
            "Apply least-privilege firewall rules and restrict unnecessary services on the target.",
            "Follow the organization's incident-response procedure before isolating the source device."
        ],
    },
    "MALICIOUS_IP_MATCH": {
        "title": "Threat-intelligence indicator match",
        "category": "Threat intelligence",
        "kind": "Indicator match requiring investigation",
        "confidence": "High indicator match; context required",
        "description": "Captured packet metadata matched an IP address that an administrator added to the local threat-indicator list. The match confirms the configured indicator was observed; it does not independently prove compromise or validate the indicator's current reputation.",
        "risk": "Communication with a known bad destination may indicate command-and-control, phishing infrastructure, malware delivery or another unwanted connection, depending on the indicator source and context.",
        "mitigation": [
            "Verify the indicator's source, confidence and last-updated date; remove stale or untrusted entries.",
            "Identify the source device and review the surrounding timestamps, ports and protocols.",
            "Check endpoint-security logs and DNS or proxy records to understand which process initiated the connection.",
            "If the indicator is current and the activity is unauthorized, block it through the approved firewall, DNS or proxy controls.",
            "Preserve relevant logs and follow the organization's incident-response and endpoint-cleanup procedures."
        ],
    },
}


def profile_for(alert_type):
    return PROFILES.get(alert_type, {
        "title": str(alert_type or "Security observation").replace("_", " ").title(),
        "category": "Other observation",
        "kind": "Security observation",
        "confidence": "Unrated",
        "description": "A stored monitoring observation requires review. No attack family has been assigned by this version of NetGuardian.",
        "risk": "Impact cannot be assessed from the available fields alone.",
        "mitigation": [
            "Review the raw event message and related packet or device history.",
            "Confirm the event with network or endpoint records before taking action.",
            "Document the investigation outcome and update detection rules if needed."
        ],
    })


def enrich_alert(alert):
    """Return an API-ready incident with parsed details and response guidance."""
    item = dict(alert)
    try:
        details = json.loads(item.get("details_json") or "{}")
        if not isinstance(details, dict):
            details = {}
    except (TypeError, ValueError):
        details = {}
    profile = profile_for(item.get("alert_type"))
    item["details"] = details
    item["title"] = profile["title"]
    item["category"] = profile["category"]
    item["kind"] = profile["kind"]
    item["confidence"] = details.get("confidence", profile["confidence"])
    item["description"] = profile["description"]
    item["risk"] = profile["risk"]
    item["mitigation"] = profile["mitigation"]
    item["source_ip"] = details.get("source_ip")
    item["destination_ip"] = details.get("destination_ip")
    item["observed_ip"] = item.get("ip")
    item["source_port"] = details.get("source_port")
    item["destination_port"] = details.get("destination_port")
    item["protocol"] = details.get("protocol")
    return item
