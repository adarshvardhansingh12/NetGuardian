"""Bounded asynchronous hostname resolution for observed local devices."""
from concurrent.futures import ThreadPoolExecutor
import time
import scanner


class IdentityResolver:
    def __init__(self, workers=4, max_pending=24, retry=120, ttl=1800):
        self.pool = ThreadPoolExecutor(max_workers=workers)
        self.max_pending = max_pending
        self.retry, self.ttl = retry, ttl
        self.pending, self.names, self.vendors = {}, {}, {}

    def enrich(self, devices, mdns_names=None):
        now = time.monotonic()
        for key, future in list(self.pending.items()):
            if future.done():
                try:
                    name = future.result() or 'unknown'
                except Exception:
                    name = 'unknown'
                self.names[key] = (name, now + (self.ttl if name != 'unknown' else self.retry))
                del self.pending[key]
        self.names = {k:v for k,v in self.names.items() if v[1] + self.ttl > now}
        for d in devices:
            mac, ip = d['mac'], d['ip']
            key = (mac, ip)
            if mac not in self.vendors:
                self.vendors[mac] = scanner.lookup_vendor(mac, allow_online_fallback=False)
            d['vendor'] = self.vendors[mac]
            name, expiry = self.names.get(key, ('unknown', 0))
            d['hostname'] = (mdns_names or {}).get(ip, name) if d['evidence'] != 'cache' else name
            if d['hostname'] == name and d['evidence'] != 'cache' and now >= expiry and key not in self.pending and len(self.pending) < self.max_pending:
                self.pending[key] = self.pool.submit(scanner.get_hostname, ip)

    def close(self):
        self.pool.shutdown(wait=False, cancel_futures=True)
