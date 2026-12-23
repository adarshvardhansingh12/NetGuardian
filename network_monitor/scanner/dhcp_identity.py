"""Only DHCP request option codes and vendor class; never retain application payloads."""
import re, hashlib

def fingerprint(options):
    fields={}
    for opt in options:
        if isinstance(opt,tuple) and len(opt)>=2: fields[opt[0]]=opt[1]
    kind=fields.get('message-type')
    if kind not in (3,'request',b'\x03'): return None
    raw=fields.get('param_req_list',[])
    if not isinstance(raw,(list,tuple,bytes,bytearray)): return None
    codes=[x for x in raw[:128] if type(x) is int and 0<=x<=255]
    vendor=fields.get('vendor_class_id',b'')
    if isinstance(vendor,bytes): vendor=vendor.decode('ascii',errors='replace')
    vendor=re.sub(r'[^a-zA-Z0-9 ._/-]','?',str(vendor))[:80]
    if not codes and not vendor: return None
    signature=','.join(map(str,codes))
    return {'options':signature,'vendor_class':vendor,'id':hashlib.sha256((signature+'|'+vendor).encode()).hexdigest()[:12]}

def from_packet(pkt):
    from scapy.layers.dhcp import BOOTP, DHCP
    from scapy.layers.l2 import Ether
    if DHCP not in pkt or BOOTP not in pkt or Ether not in pkt: return None
    boot=pkt[BOOTP]
    if boot.op!=1 or boot.htype!=1 or boot.hlen!=6: return None
    mac=':'.join(f'{b:02x}' for b in bytes(boot.chaddr)[:6])
    if mac!=pkt[Ether].src.lower() or int(mac[:2],16)&1 or mac=='00:00:00:00:00:00': return None
    value=fingerprint(pkt[DHCP].options)
    return (mac,value) if value else None
