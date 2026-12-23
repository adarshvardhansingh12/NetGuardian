"""
traffic_monitor.py
Lightweight, Wireshark-style packet capture for METADATA only — source/
destination IP, port, protocol, and packet size. Selected DHCP request options are parsed for identification; otherwise this never
reads, stores, or displays application payload content (the actual data inside a
connection — a webpage, a message, a video stream). Most traffic is
encrypted (HTTPS) anyway, so payload inspection wouldn't work without
intercepting encryption — which is a much more invasive technique than
this project is designed for.

This gives an organization real traffic-volume and protocol visibility
(useful for spotting bandwidth abuse, unusual protocols, or a device
suddenly talking to an unexpected number of destinations) without ever
seeing what any individual is actually doing or viewing.

Deployment note: network monitoring on infrastructure YOU own/administer
is standard security practice (this is what enterprise IDS/IPS and
NetFlow-style tools do) — but should be run under a documented security
policy, with monitoring disclosed to users via an IT Acceptable Use
Policy, consistent with your organization's obligations under applicable
law. This tool intentionally never stores application payload content, which
reduces (but doesn't eliminate) the privacy considerations involved in
deploying it — that responsibility sits with whoever deploys and
operates it, not with the code itself.
"""

import threading
import dhcp_identity
import time
from collections import deque, defaultdict

# Common ports mapped to a human-readable protocol/service label.
# This is service-level classification (e.g. "this is HTTPS traffic"),
# NOT content inspection (we never look at what's inside the HTTPS
# connection — that's encrypted and none of this tool's business).
PORT_LABELS = {
    80: "HTTP", 443: "HTTPS", 53: "DNS", 22: "SSH", 21: "FTP",
    25: "SMTP", 110: "POP3", 143: "IMAP", 3389: "RDP", 445: "SMB",
    3306: "MySQL", 5432: "PostgreSQL", 67: "DHCP", 68: "DHCP",
    123: "NTP", 993: "IMAPS", 995: "POP3S", 587: "SMTP (submission)",
}

_lock = threading.Lock()
_mac_ips = {}
_mac_bytes = defaultdict(int)          # mac -> bytes seen since last reset
_mac_packets = defaultdict(int)        # mac -> packets seen since last reset
_mac_dests = defaultdict(set)          # mac -> distinct destination IPs since last reset
_protocol_totals = defaultdict(int)    # protocol label -> cumulative bytes
_recent_packets = deque(maxlen=1000)    # rolling log of recent packet HEADERS only
_sniffer = None
_local_network = None
_dhcp_fingerprints = {}
_scan_observations = defaultdict(lambda: {"ports": set(), "packets": 0, "mac": ""})


def _label_for_port(port):
    return PORT_LABELS.get(port, f"port {port}")


def _handle_packet(pkt):
    """
    Called once per captured packet by scapy. Reads ONLY header fields
    (source/destination address, port, protocol, total length) — the
    application payload is not inspected or stored; selected DHCP request options are parsed separately.
    """
    try:
        from scapy.all import IP, TCP, UDP, Ether

        # DHCP request metadata is an explicit exception to header-only parsing.
        # Requests can originate from 0.0.0.0; parse before the local IP filter.
        try:
            result=dhcp_identity.from_packet(pkt)
            if result:
                mac,fp=result
                with _lock:
                    if len(_dhcp_fingerprints)<4096 or mac in _dhcp_fingerprints:
                        _dhcp_fingerprints[mac]=fp
        except Exception:
            pass
        if IP not in pkt or Ether not in pkt:
            return

        length = len(pkt)
        src_ip = pkt[IP].src
        dst_ip = pkt[IP].dst

        src_port = dst_port = None
        tcp_flags = None
        if TCP in pkt:
            proto = "TCP"
            src_port, dst_port = int(pkt[TCP].sport), int(pkt[TCP].dport)
            tcp_flags = str(pkt[TCP].flags)
            port = dst_port if dst_port in PORT_LABELS else src_port
        elif UDP in pkt:
            proto = "UDP"
            src_port, dst_port = int(pkt[UDP].sport), int(pkt[UDP].dport)
            port = dst_port if dst_port in PORT_LABELS else src_port
        else:
            proto = "OTHER"
            port = 0

        label = _label_for_port(port) if port else proto

        if _local_network is not None:
            import ipaddress
            if ipaddress.ip_address(src_ip) not in _local_network: return
        with _lock:
            # Attribute traffic volume to whichever side is the local
            # device sending this packet — good enough for volume/anomaly
            # purposes without needing full flow reconstruction.
            src_mac = pkt[Ether].src.lower()
            _mac_ips[src_mac] = src_ip
            _mac_bytes[src_mac] += length
            _mac_packets[src_mac] += 1
            _mac_dests[src_mac].add(dst_ip)
            _protocol_totals[label] += length
            if dst_port is not None:
                observation = _scan_observations[(src_ip, dst_ip)]
                observation["ports"].add(dst_port)
                observation["packets"] += 1
                observation["mac"] = src_mac
            _recent_packets.append({
                "time": time.strftime("%H:%M:%S"),
                "src_ip": src_ip,
                "dst_ip": dst_ip,
                "src_mac": src_mac,
                "src_port": src_port,
                "dst_port": dst_port,
                "tcp_flags": tcp_flags,
                "protocol": label,
                "transport": proto,
                "size": length,
            })
    except Exception:
        pass  # a single malformed/unusual packet should never crash capture


def start_capture(interface="", subnet=None):
    """
    Starts a background packet sniffer (metadata only, see module
    docstring). Safe to call once at program startup. Requires scapy +
    admin/root privileges + Npcap on Windows — same requirements as
    active scan mode. Fails gracefully (prints a message, doesn't crash
    the rest of the tool) if any of those aren't available.
    """
    global _sniffer, _local_network
    import ipaddress
    _local_network = ipaddress.IPv4Network(subnet) if subnet else None
    try:
        from scapy.all import AsyncSniffer
    except ImportError:
        print("[traffic_monitor] scapy not installed — traffic capture disabled.")
        return

    try:
        _sniffer = AsyncSniffer(prn=_handle_packet, store=False, **({"iface":interface} if interface else {}))
        _sniffer.start()
        print("[traffic_monitor] Packet capture started (headers + selected DHCP request metadata; no application content stored).")
    except PermissionError:
        print("[traffic_monitor] Traffic capture needs administrator privileges.")
    except Exception as e:
        print(f"[traffic_monitor] Traffic capture failed — is Npcap installed? Error: {e}")


def stop_capture():
    global _sniffer
    if _sniffer:
        try:
            if _sniffer.running: _sniffer.stop()
        except Exception as exc: print(f"[capture] Stop: {exc}")
        _sniffer = None


def get_and_reset_mac_bytes():
    """
    Returns {mac: bytes_seen_since_last_call} and resets the counters.
    Call this once per scan cycle so each cycle reports fresh volume for
    that interval, not a running total since the program started — this
    is what feeds the TRAFFIC_OUTLIER detection rule in detector.py.
    """
    with _lock:
        result = dict(_mac_bytes)
        _mac_bytes.clear()
        return result


def get_and_reset_mac_features():
    """
    Returns {mac: {"bytes": int, "packets": int, "dests": int}} for the
    interval since the last call, then clears the counters. These three
    numbers (plus the hour of day) are the features the ML detector uses:
    volume, packet count, and how many different hosts a device contacted.
    Only header-derived traffic features are counted; DHCP identification is separate.
    """
    with _lock:
        macs = set(_mac_bytes) | set(_mac_packets) | set(_mac_dests)
        result = {
            m: {
                "bytes": _mac_bytes.get(m, 0),
                "packets": _mac_packets.get(m, 0),
                "dests": len(_mac_dests.get(m, ())),
                "ip": _mac_ips.get(m),
            }
            for m in macs
        }
        _mac_bytes.clear()
        _mac_packets.clear()
        _mac_dests.clear()
        _mac_ips.clear()
        return result


def get_and_reset_scan_observations():
    """Return per-source/target destination-port diversity for one scan interval."""
    with _lock:
        result = [
            {"src_ip": src, "dst_ip": dst, "mac": value["mac"],
             "packets": value["packets"], "unique_dst_ports": len(value["ports"]),
             "dst_ports": sorted(value["ports"])[:40]}
            for (src, dst), value in _scan_observations.items()
        ]
        _scan_observations.clear()
        return result


def get_protocol_totals():
    """Cumulative bytes per protocol/service since the program started."""
    with _lock:
        return dict(_protocol_totals)


def get_recent_packets(limit=50):
    """Most recent captured packet HEADERS (no payload) for the dashboard."""
    with _lock:
        return list(_recent_packets)[-limit:]


def get_and_reset_recent_packets():
    """Return only newly captured packet headers since the previous scan cycle."""
    with _lock:
        result=list(_recent_packets)
        _recent_packets.clear()
        return result


def capture_running():
    return bool(_sniffer and _sniffer.running and not getattr(_sniffer,"exception",None))


def get_dhcp_fingerprints():
    with _lock: return dict(_dhcp_fingerprints)
