"""Bounded DNS-SD browsing on the selected local IPv4 network."""
import ipaddress, time, threading
from queue import Queue, Empty, Full

def local_addresses(subnet, interface=''):
    import psutil, socket
    net=ipaddress.IPv4Network(subnet)
    return [a.address for name,addrs in psutil.net_if_addrs().items() if not interface or name==interface for a in addrs if a.family==socket.AF_INET and ipaddress.IPv4Address(a.address) in net]

def discover(subnet,interface='',duration=6):
    from zeroconf import Zeroconf, ServiceBrowser, ServiceListener, IPVersion
    from scanner import MDNS_SERVICE_TYPES
    net=ipaddress.IPv4Network(subnet); ips=local_addresses(subnet,interface)
    if not ips: return {}
    pending=Queue(maxsize=64); results={}; seen=set()
    class Listener(ServiceListener):
        def add_service(self,zc,typ,name):
            try: pending.put_nowait((typ,name))
            except Full: pass
        update_service=add_service
        def remove_service(self,*args): pass
    zc=Zeroconf(interfaces=ips,ip_version=IPVersion.V4Only); browsers=[]
    try:
        browsers.append(ServiceBrowser(zc,MDNS_SERVICE_TYPES,listener=Listener()))
        deadline=time.monotonic()+duration
        while time.monotonic()<deadline and len(seen)<32:
            try: typ,name=pending.get(timeout=min(.25,max(.01,deadline-time.monotonic())))
            except Empty: continue
            if (typ,name) in seen: continue
            seen.add((typ,name)); info=zc.get_service_info(typ,name,timeout=350)
            if not info or not info.server: continue
            for ip in info.parsed_addresses(IPVersion.V4Only):
                if ipaddress.IPv4Address(ip) in net: results[ip]=info.server.rstrip('.')[:253]
        return results
    finally:
        for b in browsers: b.cancel()
        zc.close()

class MDNSDiscovery:
    def __init__(self,subnet,interface=''):
        self.subnet=subnet; self.interface=interface; self.stop=threading.Event(); self.lock=threading.Lock(); self.names={}; self.state='starting'; self.thread=None
    def start(self):
        self.thread=threading.Thread(target=self.run,daemon=True); self.thread.start()
    def run(self):
        while not self.stop.is_set():
            try:
                names=discover(self.subnet,self.interface)
                with self.lock: self.names=names; self.state=f'{len(names)} advertised names'
            except Exception as exc:
                with self.lock: self.names={}; self.state='Unavailable: '+type(exc).__name__
            print('[mDNS]',self.state,flush=True)
            self.stop.wait(60)
    def snapshot(self):
        with self.lock: return dict(self.names),self.state
    def close(self): self.stop.set()
