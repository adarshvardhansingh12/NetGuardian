"""Integration adapter for NetSentry's four advanced detectors."""
import os
from pathlib import Path
import db
import alerts
from ip_velocity import IPVelocityDetector, make_geoip2_lookup
from login_rate_limiter import LoginRateLimiter, RateLimitConfig, Decision
from mac_consistency import MACConsistencyDetector
from payload_uniformity import PayloadUniformityDetector


class AdvancedDetectorManager:
    def __init__(self, geoip_db_path=None, rate_config=None):
        self.ip_velocity = None
        geo_path = geoip_db_path or os.environ.get("NETSENTRY_GEOIP_DB")
        if geo_path and Path(geo_path).is_file():
            try:
                self.ip_velocity = IPVelocityDetector(make_geoip2_lookup(geo_path))
            except ImportError:
                print("[advanced] Install geoip2 to enable IP geolocation.")
        self.mac_consistency = MACConsistencyDetector()
        self.payload_uniformity = PayloadUniformityDetector()
        self.login_limiter = LoginRateLimiter(rate_config)

    @staticmethod
    def dispatch(items):
        for item in items:
            details = item.details or {}
            ip = details.get("ip") or details.get("to_ip") or details.get("source_ip") or ""
            ident = item.identity or ""
            mac = ident if len(ident) == 17 and ident.count(":") == 5 else ""
            message = f"[{item.detector}/{item.kind}] {item.message}"
            db.create_alert(mac, ip, f"{item.detector}:{item.kind}", message)
            alerts.dispatch(message, subject=f"NetSentry {item.severity.upper()} Alert")
        return items

    def observe_lan_device(self, ip, mac):
        self.dispatch(self.mac_consistency.observe(session_id=ip, mac=mac, ip=ip))
        if self.ip_velocity:
            self.dispatch(self.ip_velocity.observe(identity=mac, ip=ip))

    def observe_identity_ip(self, identity, source_ip):
        if self.ip_velocity:
            return self.dispatch(self.ip_velocity.observe(identity, source_ip))
        return []

    def observe_http_request(self, endpoint, source_ip, content_length):
        return self.dispatch(self.payload_uniformity.observe(endpoint, source_ip, content_length))

    def precheck_login(self, source_ip, username):
        return self.login_limiter.precheck(source_ip, username)

    def record_login(self, source_ip, username, success):
        verdict = self.login_limiter.record_attempt(source_ip, username, success)
        self.dispatch(verdict.alerts)
        return verdict

    def approve_mac_change(self, session_id, new_mac):
        return self.mac_consistency.approve_change(session_id, new_mac)

    def end_session(self, session_id):
        self.mac_consistency.end_session(session_id)

    def purge(self):
        if self.ip_velocity:
            self.ip_velocity.purge()
        self.payload_uniformity.purge()
        self.login_limiter.purge()
