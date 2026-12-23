"""Conservative advisory rules; an anomaly is not proof of an intrusion."""
from datetime import datetime
from statistics import median
import db, settings

def run_all_checks(mac, ip, is_first_seen, current_bytes=0, capture_valid=True, config=None):
    cfg=config or settings.load(); messages=[]
    def emit(kind,msg,level,details=None):
        if db.create_alert(mac,ip,kind,msg,level,cfg['cooldown_seconds'],details=details): messages.append(msg)
    base_details={"source_ip":ip,"source_mac":mac,"evidence":"local network device observation"}
    if is_first_seen: emit('NEW_DEVICE',f'Newly observed device {mac} ({ip}); verify its identity.','info',base_details)
    h=datetime.now().hour; a,b=cfg['quiet_start'],cfg['quiet_end']; quiet=(a<=h<b if a<b else h>=a or h<b) if a!=b else False
    if quiet and not db.is_baseline_device(mac): emit('QUIET_HOURS',f'Unreviewed device observed during quiet hours: {mac} ({ip}).','low',{**base_details,'evidence':f'Observed at local hour {h}; configured quiet window {a:02d}:00 to {b:02d}:00'})
    if capture_valid:
        samples=[r[0] for r in db.get_feature_history(mac,60) if r[0]>0]
        if len(samples)>=10:
            baseline=median(samples); mad=median(abs(x-baseline) for x in samples)
            threshold=max(cfg['min_spike_bytes'], baseline*cfg['spike_multiplier'],baseline+8*max(mad,1))
            if current_bytes>threshold: emit('TRAFFIC_OUTLIER',f'Traffic volume above baseline for {mac} ({ip}): {current_bytes:,} bytes vs median {baseline:,.0f}. Review normal downloads first.','medium',{**base_details,'bytes':int(current_bytes),'baseline_median_bytes':round(float(baseline),2),'threshold_bytes':round(float(threshold),2),'evidence':'Current capture interval exceeded the per-device median/MAD threshold'})
    return messages
