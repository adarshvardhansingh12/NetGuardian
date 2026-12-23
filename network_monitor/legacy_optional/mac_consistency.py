"""
mac_consistency.py -- Hardware Fingerprint Consistency (MAC Address)

Objective
---------
Identify unauthorized device switching or MAC spoofing by watching for
unexpected hardware-identifier changes while a session token is active.

How it works
------------
* The first MAC seen for a session token is "bound" to that session.
* Any later packet carrying that token from a *different* MAC is a mutation:
  either the token was stolen/replayed from another machine, or the device is
  spoofing its MAC. The binding is NOT silently updated, so every further
  mismatch keeps being reported. Repeated mutations escalate to "critical".
* Reverse check: one MAC appearing under many different sessions can mean a
  cloned/shared hardware identity.
* Malformed or multicast/broadcast source MACs are never valid for a real
  sender, so they are flagged as spoofing indicators.
* `approve_change()` lets an administrator accept a legitimate change
  (new NIC, docking station) -- the same idea as "mark device as trusted".

Limits
------
A MAC address is only visible on the local Layer-2 segment. Behind a router
you will see the router's MAC for everything, so run this where you can see
real client MACs (the same LAN / ARP view NetGuardian already uses).
Modern phones use randomized (locally-administered) MACs per network; those
are NOT alerted by default (`alert_on_randomized=False`) to avoid noise.
"""
from __future__ import annotations

import re
import threading
import time
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class Alert:
    """Common alert shape (move to a shared module if you prefer)."""
    detector: str
    identity: str
    severity: str
    kind: str
    message: str
    timestamp: float
    details: dict = field(default_factory=dict)


_PLAIN = re.compile(r"[0-9a-f]{12}")
_SEPARATED = re.compile(r"[0-9a-f]{2}([:-][0-9a-f]{2}){5}")
_CISCO = re.compile(r"[0-9a-f]{4}(\.[0-9a-f]{4}){2}")


def normalize_mac(mac: str) -> Optional[str]:
    """Return 'aa:bb:cc:dd:ee:ff' or None if `mac` is not a valid MAC string."""
    if not isinstance(mac, str):
        return None
    s = mac.strip().lower()
    if _SEPARATED.fullmatch(s):
        digits = re.sub(r"[:-]", "", s)
    elif _CISCO.fullmatch(s):
        digits = s.replace(".", "")
    elif _PLAIN.fullmatch(s):
        digits = s
    else:
        return None
    return ":".join(digits[i:i + 2] for i in range(0, 12, 2))


def is_multicast(mac: str) -> bool:
    """Group bit (LSB of first octet) set. Includes broadcast ff:ff:ff:ff:ff:ff."""
    return bool(int(mac[:2], 16) & 0x01)


def is_locally_administered(mac: str) -> bool:
    """Locally-administered bit set: randomized/software-assigned, not factory."""
    return bool(int(mac[:2], 16) & 0x02)


@dataclass
class _Binding:
    mac: str
    first_seen: float
    last_seen: float
    mismatches: int = 0
    rogue_macs: Set[str] = field(default_factory=set)


class MACConsistencyDetector:
    name = "mac_consistency"

    def __init__(
        self,
        *,
        max_mismatches: int = 3,           # mutations before escalating to critical
        max_sessions_per_mac: int = 5,     # one device with many sessions is odd
        alert_on_randomized: bool = False,
        alert_cooldown_s: float = 30.0,
    ) -> None:
        self.max_mismatches = max_mismatches
        self.max_sessions_per_mac = max_sessions_per_mac
        self.alert_on_randomized = alert_on_randomized
        self.alert_cooldown_s = alert_cooldown_s

        self._bindings: Dict[str, _Binding] = {}
        self._mac_sessions: Dict[str, Set[str]] = defaultdict(set)
        self._last_alert: Dict[Tuple[str, str], float] = {}
        self._lock = threading.Lock()

    # ------------------------------------------------------------------ API
    def observe(self, session_id: str, mac: str, ts: Optional[float] = None,
                ip: Optional[str] = None) -> List[Alert]:
        """Record a packet/request for `session_id` from hardware address `mac`."""
        ts = time.time() if ts is None else ts
        norm = normalize_mac(mac)
        alerts: List[Alert] = []

        if norm is None:
            return self._cooldown([Alert(
                self.name, session_id, "low", "malformed_mac",
                f"Unparseable MAC address {mac!r}", ts, {"raw": str(mac), "ip": ip})])
        if is_multicast(norm):
            return self._cooldown([Alert(
                self.name, session_id, "high", "invalid_source_mac",
                f"{norm} is a multicast/broadcast address and cannot be a real "
                f"source -- likely forged", ts, {"mac": norm, "ip": ip})])

        with self._lock:
            b = self._bindings.get(session_id)

            if b is None:                                   # first sighting: bind
                self._bindings[session_id] = _Binding(norm, ts, ts)
                self._mac_sessions[norm].add(session_id)
                if self.alert_on_randomized and is_locally_administered(norm):
                    alerts.append(Alert(
                        self.name, session_id, "low", "randomized_mac",
                        f"{norm} is locally administered (randomized/spoofable)",
                        ts, {"mac": norm, "ip": ip}))
                n_sessions = len(self._mac_sessions[norm])
                if n_sessions > self.max_sessions_per_mac:
                    alerts.append(Alert(
                        self.name, session_id, "medium", "mac_shared_across_sessions",
                        f"{norm} is bound to {n_sessions} sessions "
                        f"(limit {self.max_sessions_per_mac}) -- cloned identity?",
                        ts, {"mac": norm, "sessions": n_sessions}))
            else:
                b.last_seen = ts
                if norm != b.mac:                           # mutation detected
                    b.mismatches += 1
                    b.rogue_macs.add(norm)
                    sev = "critical" if b.mismatches >= self.max_mismatches else "high"
                    alerts.append(Alert(
                        self.name, session_id, sev, "mac_changed",
                        f"Session bound to {b.mac} now seen from {norm} "
                        f"(mismatch #{b.mismatches}) -- token reuse or MAC spoofing",
                        ts, {"expected_mac": b.mac, "observed_mac": norm,
                             "mismatches": b.mismatches, "ip": ip}))

            return self._cooldown(alerts)

    def approve_change(self, session_id: str, new_mac: str) -> bool:
        """Admin-approved MAC change: rebind the session and reset its counters."""
        norm = normalize_mac(new_mac)
        if norm is None or is_multicast(norm):
            return False
        with self._lock:
            b = self._bindings.get(session_id)
            if b is None:
                return False
            self._mac_sessions[b.mac].discard(session_id)
            b.mac, b.mismatches = norm, 0
            b.rogue_macs.clear()
            self._mac_sessions[norm].add(session_id)
            return True

    def end_session(self, session_id: str) -> None:
        """Forget a session (call on logout / token expiry)."""
        with self._lock:
            b = self._bindings.pop(session_id, None)
            if b:
                self._mac_sessions[b.mac].discard(session_id)
                if not self._mac_sessions[b.mac]:
                    del self._mac_sessions[b.mac]
            for key in [k for k in self._last_alert if k[0] == session_id]:
                del self._last_alert[key]

    # ------------------------------------------------------------- internals
    def _cooldown(self, alerts: List[Alert]) -> List[Alert]:
        out = []
        for a in alerts:
            key = (a.identity, a.kind)
            last = self._last_alert.get(key)
            if last is None or a.timestamp - last >= self.alert_cooldown_s:
                self._last_alert[key] = a.timestamp
                out.append(a)
        return out


# ------------------------------------------------------------------- demo
if __name__ == "__main__":
    det = MACConsistencyDetector(max_mismatches=3)
    t = 1_700_000_000.0

    print("-- normal session (same MAC, different notation)")
    print(det.observe("sess-1", "AA-BB-CC-11-22-33", t))
    print(det.observe("sess-1", "aabb.cc11.2233", t + 5))

    print("-- same token from a different machine")
    for i, rogue in enumerate(["de:ad:be:ef:00:01", "de:ad:be:ef:00:02", "de:ad:be:ef:00:03"]):
        for a in det.observe("sess-1", rogue, t + 100 + i * 60, ip="192.168.1.77"):
            print(f"[{a.severity}] {a.kind}: {a.message}")

    print("-- forged broadcast source MAC")
    for a in det.observe("sess-2", "ff:ff:ff:ff:ff:ff", t):
        print(f"[{a.severity}] {a.kind}: {a.message}")

    print("-- admin approves a legitimate NIC swap")
    print("approved:", det.approve_change("sess-1", "10:22:33:44:55:66"))
    print("alerts after approval:", det.observe("sess-1", "10:22:33:44:55:66", t + 400))
