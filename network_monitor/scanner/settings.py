"""Validated scanner settings persisted by the dashboard; restart scanner to apply."""
import json, ipaddress, os
from pathlib import Path
PATH = Path(os.getenv('NETGUARDIAN_SETTINGS', str(Path(__file__).resolve().parents[1]/'data'/'settings.json')))
DEFAULTS = dict(scan_interval=30, subnet='', interface='', active_scan=True, capture=True, ml=True, min_samples=50, spike_multiplier=5.0, min_spike_bytes=1000000, cooldown_seconds=600, quiet_start=1, quiet_end=5, retention_days=30, port_scan_unique_ports=20, port_scan_min_packets=25)

def validate(values):
    if not isinstance(values,dict) or set(values)-set(DEFAULTS): raise ValueError('Unknown settings')
    d={**DEFAULTS,**values}
    for k,lo,hi in [('scan_interval',10,300),('min_samples',20,500),('spike_multiplier',2,30),('min_spike_bytes',10000,1000000000),('cooldown_seconds',60,86400),('quiet_start',0,23),('quiet_end',0,23),('retention_days',1,365),('port_scan_unique_ports',5,200),('port_scan_min_packets',10,2000)]:
        v=d[k]
        if isinstance(v,bool) or not isinstance(v,(int,float)) or not lo<=v<=hi or (k!='spike_multiplier' and not isinstance(v,int)): raise ValueError(f'Invalid {k}')
    for k in ('active_scan','capture','ml'):
        if type(d[k]) is not bool: raise ValueError(f'Invalid {k}')
    for k in ('subnet','interface'):
        if not isinstance(d[k],str) or len(d[k])>200: raise ValueError(f'Invalid {k}')
    if d['subnet']:
        n=ipaddress.IPv4Network(d['subnet'],strict=False)
        if n.num_addresses>4096 or not n.is_private or n.is_loopback or n.is_link_local: raise ValueError('Use a private local IPv4 subnet, /20 or smaller')
        d['subnet']=str(n)
    return d

def load():
    return validate(json.loads(PATH.read_text()) if PATH.exists() else {})

def save(values):
    d=validate(values); PATH.parent.mkdir(parents=True,exist_ok=True)
    tmp=PATH.with_suffix('.tmp'); tmp.write_text(json.dumps(d,indent=2)); tmp.replace(PATH); return d
