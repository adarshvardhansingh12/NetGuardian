"""Offline demonstration. Synthetic telemetry only, isolated from live data."""
import os, sys, random, time, tempfile
from pathlib import Path
from datetime import datetime, timedelta
ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT/'scanner'))
# Fixed isolated location, never overwrite live history. Use a new DB per demo.
work=Path(tempfile.mkdtemp(prefix='netguardian-demo-'))
os.environ['NETGUARDIAN_DB']=str(work/'demo.db')
os.environ['NETGUARDIAN_SETTINGS']=str(work/'settings.json')
import db, settings, main
from dashboard.app import app, credentials
import threading
cfg=settings.load(); rng=random.Random(42)
# Locally administered fictional hardware addresses; documentation-only IPs.
devices=[dict(mac=f'02:00:00:00:00:{i:02x}',ip=f'192.0.2.{i}',hostname=name,vendor='Synthetic device',evidence='traffic') for i,name in enumerate(['Demo router','Demo workstation','Demo phone','Demo IoT sensor'],1)]
db.init_db();db.set_runtime('mode','demo')
# Synthetic-only indicators and incident examples make the intelligence tab
# demonstrable without scanning a real network or claiming real malicious IPs.
demo_ioc='203.0.113.66'  # TEST-NET-3 documentation address; never a live threat claim
db.upsert_threat_indicator(demo_ioc,'Synthetic demo indicator','high','Documentation-only address used to demonstrate exact IOC matching.')
db.create_alert('', '192.0.2.1', 'IP_MAC_CONFLICT',
    'DEMO: Multiple MAC addresses claimed one documentation IP; investigate possible conflict / ARP spoofing.',
    'medium', 60, details={'destination_ip':'192.0.2.1','observed_macs':['02:00:00:00:00:01','02:00:00:00:00:02'],'evidence':'Synthetic demo observation only.'})
db.create_alert('02:00:00:00:00:02','192.0.2.200','PORT_SCAN_SUSPECTED',
    'DEMO: Synthetic endpoint contacted many ports on a documentation target.',
    'high',60,details={'source_ip':'192.0.2.2','destination_ip':'192.0.2.200','source_mac':'02:00:00:00:00:02','protocol':'TCP/UDP','destination_ports':list(range(20,45)),'unique_destination_ports':25,'packet_count':40,'evidence':'Synthetic demo observation only.'})
db.create_alert('02:00:00:00:00:02',demo_ioc,'MALICIOUS_IP_MATCH',
    f'DEMO: Synthetic packet matched local documentation indicator {demo_ioc}.',
    'high',60,details={'source_ip':'192.0.2.2','destination_ip':demo_ioc,'source_mac':'02:00:00:00:00:02','source_port':51515,'destination_port':443,'protocol':'TCP','indicator_source':'Synthetic demo indicator','confidence':'Synthetic demonstration only','evidence':'Synthetic demo packet matched a local test indicator.'})
db.create_alert('02:00:00:00:00:02','192.0.2.2','TRAFFIC_OUTLIER',
    'DEMO: Synthetic traffic-volume spike exceeded the demonstration device baseline.',
    'medium',60,details={'source_ip':'192.0.2.2','source_mac':'02:00:00:00:00:02','bytes':6000000,'baseline_median_bytes':95000,'threshold_bytes':1000000,'evidence':'Synthetic demonstration data only.'})
db.create_alert('02:00:00:00:00:03','192.0.2.3','ML_ANOMALY',
    'DEMO: Synthetic Isolation Forest anomaly for a demonstration device.',
    'medium',60,details={'source_ip':'192.0.2.3','source_mac':'02:00:00:00:00:03','bytes':1800000,'packets':1800,'unique_destinations':22,'model':'Isolation Forest','model_score':-0.18,'evidence':'Synthetic demonstration data only.'})
db.create_alert('02:00:00:00:00:04','192.0.2.4','QUIET_HOURS',
    'DEMO: Synthetic untrusted device observation during configured quiet hours.',
    'low',60,details={'source_ip':'192.0.2.4','source_mac':'02:00:00:00:00:04','evidence':'Synthetic demonstration data only.'})
db.create_alert('02:00:00:00:00:04','192.0.2.4','NEW_DEVICE',
    'DEMO: Newly observed synthetic device; verify its identity.',
    'info',60,details={'source_ip':'192.0.2.4','source_mac':'02:00:00:00:00:04','evidence':'Synthetic demonstration data only.'})
# Backdated, explicitly synthetic per-device readings for the hourly graph.
# Populate the preceding 23 hours with different device activity patterns.
now = datetime.now()
current_hour = now.replace(minute=0, second=0, microsecond=0)
seed_rows = []
for device_index, d in enumerate(devices):
    db.upsert_device(d['mac'], d['ip'], d['hostname'], d['vendor'])
    for offset in range(23, 0, -1):
        hour = current_hour - timedelta(hours=offset)
        # Synthetic gaps demonstrate that no data is different from a zero.
        if (offset + device_index * 3) % 13 == 0:
            continue
        count = 3 + ((hour.hour + device_index) % 4)
        for index in range(count):
            n = rng.randint(70000, 120000)
            stamp = hour + timedelta(minutes=index * 8)
            seed_rows.append((d['mac'], d['ip'], stamp.isoformat(), n, n//1000, 4, 1))
conn = db.get_connection()
try:
    conn.executemany("""INSERT INTO connection_log
        (mac, ip, timestamp, bytes_transferred, packets, unique_dests, valid_capture)
        VALUES (?, ?, ?, ?, ?, ?, ?)""", seed_rows)
    conn.commit()
finally:
    conn.close()
db.mark_as_baseline(devices[0]['mac'])
# Populate graph with synthetic intervals, labelled demo in dashboard and exports.
for i in range(35): db.record_traffic(rng.randint(200000,500000),rng.randint(300,500),30)

def feed():
    cycle=0
    while True:
        fs={}
        for d in devices:
            n=6000000 if cycle%4==0 and d==devices[1] else rng.randint(70000,120000)
            fs[d['mac']]={'bytes':n,'packets':n//1000,'dests':4 if n<1000000 else 30,'ip':d['ip']}
        demo_packets=[{'time':datetime.now().strftime('%H:%M:%S'),'src_ip':devices[1]['ip'],'dst_ip':demo_ioc,
                       'src_mac':devices[1]['mac'],'src_port':51515,'dst_port':443,'protocol':'HTTPS','transport':'TCP','size':1200}]
        demo_scans=[{'src_ip':devices[1]['ip'],'dst_ip':'192.0.2.200','mac':devices[1]['mac'],
                     'packets':40,'unique_dst_ports':25,'dst_ports':list(range(20,45))}]
        main.process_cycle(devices,fs,cfg,True,30,scan_observations=demo_scans,recent_packets=demo_packets)
        db.set_protocol_stats({'HTTPS':sum(f['bytes'] for f in fs.values()),'DNS':10000,'DHCP':2000})
        db.set_recent_packets([{'time':datetime.now().strftime('%H:%M:%S'),'src_ip':d['ip'],'dst_ip':'192.0.2.200','protocol':'HTTPS','size':1200,'src_mac':d['mac']} for d in devices]+demo_packets)
        db.set_runtime('heartbeat',{'at':datetime.now().isoformat(),'interval':30,'capture':True,'subnet':'192.0.2.0/24 (synthetic)','observed':len(devices),'error':None})
        cycle+=1;time.sleep(10)

# Prevent all external notifications from synthetic runs.
main.alerts.dispatch=lambda message: print('[DEMO]',message)
threading.Thread(target=feed,daemon=True).start()
print('SYNTHETIC DEMO ONLY — no real network scanning or capture')
print('Dashboard: http://127.0.0.1:5000 | admin | password:', credentials(),flush=True)
app.run(host='127.0.0.1',port=5000,debug=False)
