
"""
db.py - NetGuardian Database Manager

Stores:
1. Known network devices
2. Connection history
3. Security alerts
4. Protocol statistics
5. Recent packet metadata

Payload contents are never stored.
"""

import sqlite3
import os
import json
from datetime import timedelta
from datetime import datetime
from pathlib import Path

DB_PATH = Path(os.getenv("NETGUARDIAN_DB", str(Path(__file__).parent.parent / "data" / "network_monitor.db")))


def get_connection():
    """Create and return a SQLite database connection."""
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize database tables and migrate older databases."""
    conn = get_connection()

    try:
        cur = conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")

        cur.execute("""
            CREATE TABLE IF NOT EXISTS known_devices (
                mac TEXT PRIMARY KEY,
                hostname TEXT,
                vendor TEXT,
                first_seen TEXT,
                last_seen TEXT,
                is_baseline INTEGER DEFAULT 0
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS connection_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT,
                ip TEXT,
                timestamp TEXT,
                bytes_transferred INTEGER DEFAULT 0,
                packets INTEGER DEFAULT 0,
                unique_dests INTEGER DEFAULT 0
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                mac TEXT,
                ip TEXT,
                alert_type TEXT,
                message TEXT,
                timestamp TEXT,
                acknowledged INTEGER DEFAULT 0
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS protocol_stats (
                protocol TEXT PRIMARY KEY,
                packet_count INTEGER DEFAULT 0,
                updated_at TEXT
            )
        """)

        cur.execute("""
            CREATE TABLE IF NOT EXISTS recent_packets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                time TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                protocol TEXT,
                size INTEGER DEFAULT 0,
                src_mac TEXT,
                src_port INTEGER,
                dst_port INTEGER,
                tcp_flags TEXT
            )
        """)

        # Migrate older connection_log tables.
        columns = {
            row["name"]
            for row in cur.execute(
                "PRAGMA table_info(connection_log)"
            ).fetchall()
        }

        if "packets" not in columns:
            cur.execute("""
                ALTER TABLE connection_log
                ADD COLUMN packets INTEGER DEFAULT 0
            """)

        if "unique_dests" not in columns:
            cur.execute("""
                ALTER TABLE connection_log
                ADD COLUMN unique_dests INTEGER DEFAULT 0
            """)

        for table, column, definition in [
            ("known_devices", "last_ip", "TEXT"),
            ("known_devices", "dhcp_fingerprint", "TEXT"),
            ("known_devices", "dhcp_seen", "TEXT"),
            ("known_devices", "evidence", "TEXT DEFAULT 'legacy'"),
            ("connection_log", "valid_capture", "INTEGER DEFAULT 0"),
            ("alerts", "severity", "TEXT DEFAULT 'low'"),
            ("alerts", "details_json", "TEXT DEFAULT '{}'"),
            ("recent_packets", "src_mac", "TEXT"),
            ("recent_packets", "src_port", "INTEGER"),
            ("recent_packets", "dst_port", "INTEGER"),
            ("recent_packets", "tcp_flags", "TEXT"),
        ]:
            if column not in {r["name"] for r in cur.execute(f"PRAGMA table_info({table})")}:
                cur.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")
        cur.execute("CREATE TABLE IF NOT EXISTS runtime (key TEXT PRIMARY KEY, value TEXT)")
        cur.execute("""CREATE TABLE IF NOT EXISTS threat_indicators (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT NOT NULL UNIQUE,
            source TEXT NOT NULL DEFAULT 'Manual analyst entry',
            severity TEXT NOT NULL DEFAULT 'high',
            notes TEXT DEFAULT '',
            added_at TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1
        )""")
        cur.execute("CREATE TABLE IF NOT EXISTS traffic_history (id INTEGER PRIMARY KEY, timestamp TEXT, bytes INTEGER, packets INTEGER, seconds REAL)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_conn_mac ON connection_log(mac,id)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_alert_cooldown ON alerts(mac,alert_type,timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_conn_time ON connection_log(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_conn_mac_time ON connection_log(mac,timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_history_time ON traffic_history(timestamp)")
        cur.execute("CREATE INDEX IF NOT EXISTS ix_ioc_ip ON threat_indicators(ip,active)")
        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def upsert_device(mac, ip, hostname="unknown", vendor="unknown", evidence="active"):
    conn = get_connection()
    try:
        now = datetime.now().isoformat()
        old = conn.execute("SELECT evidence FROM known_devices WHERE mac=?", (mac,)).fetchone()
        conn.execute("""INSERT INTO known_devices(mac,hostname,vendor,first_seen,last_seen,last_ip,evidence)
          VALUES(?,?,?,?,?,?,?) ON CONFLICT(mac) DO UPDATE SET
          hostname=CASE WHEN excluded.hostname='unknown' THEN known_devices.hostname ELSE excluded.hostname END,
          vendor=CASE WHEN excluded.vendor='unknown' THEN known_devices.vendor ELSE excluded.vendor END,
          last_seen=CASE WHEN excluded.evidence='cache' THEN known_devices.last_seen ELSE excluded.last_seen END,
          last_ip=CASE WHEN excluded.evidence='cache' AND known_devices.last_ip IS NOT NULL THEN known_devices.last_ip ELSE excluded.last_ip END,
          evidence=CASE WHEN excluded.evidence='cache' THEN known_devices.evidence ELSE excluded.evidence END""", (mac,hostname,vendor,now,now,ip,evidence))
        conn.commit(); return old is None or (old[0] == "cache" and evidence != "cache")
    finally: conn.close()


def mark_as_baseline(mac):
    """Mark a device as trusted."""
    conn = get_connection()

    try:
        conn.execute(
            "UPDATE known_devices SET is_baseline = 1 WHERE mac = ?",
            (mac,)
        )
        conn.commit()
    finally:
        conn.close()


def is_baseline_device(mac):
    """Check whether a device is trusted."""
    conn = get_connection()

    try:
        row = conn.execute(
            "SELECT is_baseline FROM known_devices WHERE mac = ?",
            (mac,)
        ).fetchone()

        return bool(row and row["is_baseline"] == 1)

    finally:
        conn.close()


def log_connection(
    mac,
    ip,
    bytes_transferred=0,
    packets=0,
    unique_dests=0, valid_capture=False
):
    """Save network connection statistics."""
    conn = get_connection()

    try:
        conn.execute("""
            INSERT INTO connection_log
            (mac, ip, timestamp, bytes_transferred, packets, unique_dests, valid_capture)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            mac,
            ip,
            datetime.now().isoformat(),
            bytes_transferred,
            packets,
            unique_dests, int(valid_capture)
        ))

        conn.commit()

    finally:
        conn.close()


def create_alert(mac, ip, alert_type, message, severity=None, cooldown=600, details=None):
    """Persist an advisory alert and optional structured incident evidence."""
    severity = severity or {"NEW_DEVICE":"info","QUIET_HOURS":"low","TRAFFIC_OUTLIER":"medium","ML_ANOMALY":"medium","IP_MAC_CONFLICT":"medium","PORT_SCAN_SUSPECTED":"high","MALICIOUS_IP_MATCH":"high"}.get(alert_type,"medium")
    conn = get_connection()
    try:
        conn.execute("BEGIN IMMEDIATE")
        cutoff=(datetime.now()-timedelta(seconds=cooldown)).isoformat()
        if conn.execute("SELECT 1 FROM alerts WHERE mac=? AND ip=? AND alert_type=? AND timestamp>=?",(mac,ip,alert_type,cutoff)).fetchone():
            conn.rollback(); return False
        conn.execute("INSERT INTO alerts(mac,ip,alert_type,message,timestamp,severity,details_json) VALUES(?,?,?,?,?,?,?)",(mac,ip,alert_type,message,datetime.now().isoformat(),severity,json.dumps(details or {}, separators=(",",":"))))
        conn.commit(); return True
    finally: conn.close()


def get_all_devices():
    """Return all discovered devices."""
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT * FROM known_devices
            ORDER BY last_seen DESC
        """).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def get_recent_alerts(limit=50):
    """Return recent security alerts."""
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT * FROM alerts
            ORDER BY timestamp DESC
            LIMIT ?
        """, (int(limit),)).fetchall()

        return [dict(row) for row in rows]

    finally:
        conn.close()


def get_average_bytes_for_device(mac, lookback=20):
    """Calculate average transferred bytes for a device."""
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT bytes_transferred
            FROM connection_log
            WHERE mac = ?
            ORDER BY timestamp DESC
            LIMIT ?
        """, (mac, int(lookback))).fetchall()

        if not rows:
            return 0

        values = [row["bytes_transferred"] for row in rows]
        return sum(values) / len(values)

    finally:
        conn.close()


# ---------------------------------------------------------
# PROTOCOL STATISTICS
# ---------------------------------------------------------

def set_protocol_stats(protocol_stats):
    """Save latest packet totals for each protocol."""
    if protocol_stats is None:
        protocol_stats = {}

    if not hasattr(protocol_stats, "items"):
        raise TypeError("protocol_stats must be a dictionary or mapping")

    conn = get_connection()

    try:
        cur = conn.cursor()
        now = datetime.now().isoformat()

        cur.execute("DELETE FROM protocol_stats")
        for protocol, count in protocol_stats.items():
            cur.execute("""
                INSERT INTO protocol_stats
                (protocol, packet_count, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(protocol) DO UPDATE SET
                    packet_count = excluded.packet_count,
                    updated_at = excluded.updated_at
            """, (str(protocol), int(count), now))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def get_protocol_stats():
    """Retrieve protocol statistics."""
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT protocol, packet_count
            FROM protocol_stats
            ORDER BY protocol
        """).fetchall()

        return {
            row["protocol"]: row["packet_count"]
            for row in rows
        }

    finally:
        conn.close()


# ---------------------------------------------------------
# RECENT PACKET METADATA
# ---------------------------------------------------------

def set_recent_packets(packets):
    """
    Replace the recent packet snapshot.

    Expected packet dictionary:
    {
        "time": "...",
        "src_ip": "...",
        "dst_ip": "...",
        "protocol": "TCP",
        "size": 1200
    }
    """
    if packets is None:
        packets = []

    conn = get_connection()

    try:
        cur = conn.cursor()

        cur.execute("DELETE FROM recent_packets")

        for packet in packets:
            if not isinstance(packet, dict):
                raise TypeError("Each packet must be a dictionary")

            cur.execute("""
                INSERT INTO recent_packets
                (time, src_ip, dst_ip, protocol, size, src_mac, src_port, dst_port, tcp_flags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                packet.get("time"), packet.get("src_ip"), packet.get("dst_ip"),
                packet.get("protocol"), int(packet.get("size", 0)),
                packet.get("src_mac"), packet.get("src_port"), packet.get("dst_port"),
                packet.get("tcp_flags")
            ))

        conn.commit()

    except Exception:
        conn.rollback()
        raise

    finally:
        conn.close()


def get_recent_packets(limit=50):
    """Retrieve recent packet metadata for the dashboard."""
    conn = get_connection()

    try:
        rows = conn.execute("""
            SELECT time, src_ip, dst_ip, protocol, size, src_mac, src_port, dst_port, tcp_flags
            FROM recent_packets
            ORDER BY id DESC
            LIMIT ?
        """, (max(0, int(limit)),)).fetchall()

        return [dict(row) for row in reversed(rows)]

    finally:
        conn.close()


def get_feature_history(mac, limit=500):
    conn=get_connection()
    try:
        rows=conn.execute("SELECT bytes_transferred,packets,unique_dests,timestamp FROM connection_log WHERE mac=? AND valid_capture=1 ORDER BY id DESC LIMIT ?",(mac,int(limit))).fetchall()
        return [[r[0],r[1],r[2],datetime.fromisoformat(r[3]).hour] for r in reversed(rows)]
    finally: conn.close()


def device_hourly_traffic(mac, now=None):
    """Return 24 local clock-hour buckets (23 prior hours + current partial hour).

    Only validated capture intervals are counted. An interval is attributed to
    its end/log timestamp; this is observed sender traffic, not ISP usage.
    Missing observations are null, not measured zero. No raw packets are needed.
    """
    now = now or datetime.now()
    current_hour = now.replace(minute=0, second=0, microsecond=0)
    start = current_hour - timedelta(hours=23)
    conn = get_connection()
    try:
        device = conn.execute(
            "SELECT mac,hostname,vendor,last_ip FROM known_devices WHERE mac=?",
            (mac,)
        ).fetchone()
        if device is None:
            return None
        rows = conn.execute("""
            SELECT substr(timestamp, 1, 13) AS hour_key,
                   SUM(bytes_transferred) AS byte_total,
                   SUM(packets) AS packet_total,
                   COUNT(*) AS samples
              FROM connection_log
             WHERE mac=? AND valid_capture=1
               AND timestamp>=? AND timestamp<=?
             GROUP BY hour_key
        """, (mac, start.isoformat(), now.isoformat())).fetchall()
    finally:
        conn.close()
    by_hour = {r["hour_key"]: r for r in rows}
    buckets = []
    for i in range(24):
        hour = start + timedelta(hours=i)
        row = by_hour.get(hour.strftime("%Y-%m-%dT%H"))
        buckets.append({
            "start": hour.isoformat(timespec="minutes"),
            "bytes": int(row["byte_total"] or 0) if row else None,
            "packets": int(row["packet_total"] or 0) if row else None,
            "samples": int(row["samples"]) if row else 0,
            "partial": i == 23,
        })
    observed = [b for b in buckets if b["samples"]]
    peak = max(observed, key=lambda b: b["bytes"]) if observed else None
    return {
        "device": dict(device),
        "start": start.isoformat(timespec="minutes"),
        "as_of": now.isoformat(timespec="seconds"),
        "time_basis": "monitor local clock",
        "buckets": buckets,
        "summary": {
            "total_bytes": sum(b["bytes"] for b in observed),
            "total_packets": sum(b["packets"] for b in observed),
            "observed_hours": len(observed),
            "samples": sum(b["samples"] for b in observed),
            "peak_hour": peak["start"] if peak else None,
            "peak_bytes": peak["bytes"] if peak else None,
        },
    }


def set_runtime(key,value):
    conn=get_connection()
    try:
        conn.execute("INSERT INTO runtime VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",(key,json.dumps(value))); conn.commit()
    finally: conn.close()


def get_runtime(key,default=None):
    conn=get_connection()
    try:
        r=conn.execute("SELECT value FROM runtime WHERE key=?",(key,)).fetchone(); return json.loads(r[0]) if r else default
    finally: conn.close()


def record_traffic(byte_count,packets,seconds):
    conn=get_connection()
    try:
        conn.execute("INSERT INTO traffic_history(timestamp,bytes,packets,seconds) VALUES(?,?,?,?)",(datetime.now().isoformat(),byte_count,packets,seconds)); conn.commit()
    finally: conn.close()


def history(limit=120):
    conn=get_connection()
    try: return [dict(r) for r in reversed(conn.execute("SELECT timestamp,bytes,packets,seconds FROM traffic_history ORDER BY id DESC LIMIT ?",(limit,)).fetchall())]
    finally: conn.close()


def cleanup(days):
    conn=get_connection(); cutoff=(datetime.now()-timedelta(days=days)).isoformat()
    try:
        for table in ('connection_log','alerts','traffic_history'):
            conn.execute(f"DELETE FROM {table} WHERE timestamp < ?",(cutoff,))
        conn.commit()
    finally: conn.close()


def save_dhcp_fingerprint(mac, fingerprint):
    conn=get_connection()
    try:
        conn.execute('UPDATE known_devices SET dhcp_fingerprint=?, dhcp_seen=? WHERE mac=?',(json.dumps(fingerprint),datetime.now().isoformat(),mac)); conn.commit()
    finally: conn.close()


# ---------------------------------------------------------
# LOCAL THREAT-INTELLIGENCE INDICATORS (IP ADDRESSES ONLY)
# ---------------------------------------------------------

def upsert_threat_indicator(ip, source="Manual analyst entry", severity="high", notes=""):
    """Add or reactivate an analyst-supplied IP indicator; no reputation is inferred."""
    conn=get_connection()
    try:
        now=datetime.now().isoformat()
        conn.execute("""INSERT INTO threat_indicators(ip,source,severity,notes,added_at,active)
            VALUES(?,?,?,?,?,1) ON CONFLICT(ip) DO UPDATE SET
            source=excluded.source,severity=excluded.severity,notes=excluded.notes,added_at=excluded.added_at,active=1""",
            (ip,source,severity,notes,now))
        conn.commit()
        row=conn.execute("SELECT * FROM threat_indicators WHERE ip=?",(ip,)).fetchone()
        return dict(row)
    finally: conn.close()

def get_threat_indicators(active_only=True):
    conn=get_connection()
    try:
        query="SELECT * FROM threat_indicators" + (" WHERE active=1" if active_only else "") + " ORDER BY added_at DESC"
        return [dict(r) for r in conn.execute(query).fetchall()]
    finally: conn.close()

def deactivate_threat_indicator(indicator_id):
    conn=get_connection()
    try:
        cur=conn.execute("UPDATE threat_indicators SET active=0 WHERE id=? AND active=1",(int(indicator_id),))
        conn.commit()
        return cur.rowcount > 0
    finally: conn.close()
