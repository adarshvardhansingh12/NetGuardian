"""Run on an authorized local network. Separate process from Flask dashboard."""
import time, ipaddress, argparse, traceback
from datetime import datetime
import db, scanner, detector, traffic_monitor, alerts, settings
from identity import IdentityResolver
from mdns_identity import MDNSDiscovery
try:
    import ml_detector
except ImportError:
    ml_detector=None


def merge_devices(cached,active,features,subnet):
    network=ipaddress.IPv4Network(subnet) if subnet else None
    devices={}
    for evidence, items in [('cache',cached),('active',active),('traffic',[{'mac':m,'ip':f.get('ip')} for m,f in features.items()])]:
        for item in items:
            try:
                mac=item['mac'].lower(); ip=ipaddress.IPv4Address(item['ip'])
                if scanner.is_broadcast_or_multicast(mac) or not network or ip not in network or ip in (network.network_address,network.broadcast_address): continue
                devices[mac]={'mac':mac,'ip':str(ip),'evidence':evidence}
            except (ValueError,TypeError,KeyError): continue
    return list(devices.values())


def process_cycle(devices,features,cfg,capture,seconds,scan_observations=None,recent_packets=None):
    status={}; live=0
    ip_groups={}
    for device in devices:
        if device['evidence']!='cache': ip_groups.setdefault(device['ip'],set()).add(device['mac'])
    for ip,macs in ip_groups.items():
        if len(macs)>1:
            message=f'Multiple MAC addresses observed for {ip} in the same cycle. Check DHCP, proxy ARP or possible address conflict / ARP spoofing.'
            details={'destination_ip':ip,'observed_macs':sorted(macs),'evidence':'Multiple distinct source MAC addresses claimed the same IPv4 address during one scan cycle'}
            if db.create_alert('',ip,'IP_MAC_CONFLICT',message,'medium',cfg['cooldown_seconds'],details=details): alerts.dispatch(message)
    # Heuristic port-scan detection: many destination ports on one target
    # from one local source during a single configured scan interval.
    for observation in (scan_observations or []):
        if (observation.get('unique_dst_ports',0) >= cfg.get('port_scan_unique_ports',20)
                and observation.get('packets',0) >= cfg.get('port_scan_min_packets',25)):
            src_ip=observation.get('src_ip',''); dst_ip=observation.get('dst_ip','')
            ports=observation.get('dst_ports',[])
            message=(f'Possible port scan from {src_ip} to {dst_ip}: '
                     f"{observation.get('unique_dst_ports')} destination ports across "
                     f"{observation.get('packets')} packets in one scan interval. Verify approved scanning activity.")
            details={'source_ip':src_ip,'destination_ip':dst_ip,'source_mac':observation.get('mac'),
                     'protocol':'TCP/UDP','destination_ports':ports,
                     'unique_destination_ports':int(observation.get('unique_dst_ports',0)),
                     'packet_count':int(observation.get('packets',0)),
                     'evidence':'Per-interval metadata threshold exceeded; packet payloads were not inspected'}
            if db.create_alert(observation.get('mac',''),dst_ip,'PORT_SCAN_SUSPECTED',message,'high',cfg['cooldown_seconds'],details=details):
                alerts.dispatch(message)

    # Match observed packet destination IPs against analyst-supplied local IOCs.
    # No external reputation lookup is performed and no traffic is blocked.
    indicators={item['ip']:item for item in db.get_threat_indicators(active_only=True)}
    for packet in (recent_packets or []):
        destination=packet.get('dst_ip')
        indicator=indicators.get(destination)
        if not indicator:
            continue
        src_ip=packet.get('src_ip'); src_mac=packet.get('src_mac') or ''
        message=(f"Observed traffic from {src_ip} to configured threat indicator {destination} "
                 f"({indicator.get('source') or 'analyst-supplied source'}). Verify indicator freshness and endpoint context.")
        details={'source_ip':src_ip,'destination_ip':destination,'source_mac':src_mac,
                 'source_port':packet.get('src_port'),'destination_port':packet.get('dst_port'),
                 'protocol':packet.get('transport') or packet.get('protocol'),
                 'packet_size':packet.get('size'),'indicator_source':indicator.get('source'),
                 'indicator_severity':indicator.get('severity'),'indicator_notes':indicator.get('notes'),
                 'confidence':'High indicator match; context required',
                 'evidence':'Captured packet destination exactly matched an active local threat indicator'}
        if db.create_alert(src_mac,destination,'MALICIOUS_IP_MATCH',message,indicator.get('severity') or 'high',cfg['cooldown_seconds'],details=details):
            alerts.dispatch(message)

    for d in devices:
        mac,ip,evidence=d['mac'],d['ip'],d['evidence']; fresh=evidence!='cache'
        first=db.upsert_device(mac,ip,hostname=d.get('hostname','unknown'),vendor=d.get('vendor','unknown'),evidence=evidence)
        if not fresh: continue
        live+=1; f=features.get(mac,{'bytes':0,'packets':0,'dests':0}); valid=capture and f['packets']>0 and 0.75*cfg['scan_interval']<=seconds<=1.25*cfg['scan_interval']
        messages=detector.run_all_checks(mac,ip,first,f['bytes'],valid,cfg)
        if cfg['ml'] and ml_detector and valid:
            try:
                status[mac],msg=ml_detector.check_ml_anomaly(mac,ip,f,cfg)
                if msg: messages.append(msg)
            except Exception as exc:
                status[mac]={'ready':False,'samples':0,'required':cfg['min_samples'],'reason':str(exc)[:120]}
                print('[ML] scoring failed:',exc)
        db.log_connection(mac,ip,f['bytes'],f['packets'],f['dests'],valid_capture=valid)
        for msg in messages: alerts.dispatch(msg)
    if capture: db.record_traffic(sum(f['bytes'] for f in features.values()),sum(f['packets'] for f in features.values()),seconds)
    db.set_runtime('ml',{'enabled':cfg['ml'],'dependency_available':ml_detector is not None,'devices':status})
    return live


def main():
    cfg=settings.load(); db.init_db(); subnet=scanner.get_local_subnet(cfg['interface'])
    if cfg['subnet']:
        if not subnet or not ipaddress.IPv4Network(cfg['subnet']).subnet_of(ipaddress.IPv4Network(subnet)):
            raise SystemExit('Configured subnet must be within the detected selected interface network. Check interface settings.')
        subnet=cfg['subnet']
    if not subnet: print('[scanner] No eligible local subnet; configure interface/subnet in dashboard and restart.')
    if cfg['capture'] and subnet: traffic_monitor.start_capture(cfg['interface'],subnet)
    db.set_runtime('mode','live'); last=time.monotonic(); cleaned=0
    identity=IdentityResolver()
    mdns=MDNSDiscovery(subnet,cfg['interface']) if subnet else None
    if mdns: mdns.start()
    saved_fingerprints={}
    try:
        while True:
            start=time.monotonic()
            try:
                active=scanner.get_devices_active_scan(subnet,interface=cfg['interface']) if subnet and cfg['active_scan'] else []
                cached=scanner.get_devices_from_arp_table() if subnet else []
                features=traffic_monitor.get_and_reset_mac_features(); now=time.monotonic(); capture=traffic_monitor.capture_running()
                scan_observations=traffic_monitor.get_and_reset_scan_observations()
                recent_packets=traffic_monitor.get_and_reset_recent_packets()
                devices=merge_devices(cached,active,features,subnet)
                names,mdns_state=mdns.snapshot() if mdns else ({},'No local subnet')
                identity.enrich(devices,names)
                live=process_cycle(devices,features,cfg,capture,max(now-last,0.1),scan_observations,recent_packets); last=now
                fingerprints=traffic_monitor.get_dhcp_fingerprints()
                for d in devices:
                    mac=d['mac']; fp=fingerprints.get(mac)
                    if fp and saved_fingerprints.get(mac)!=fp:
                        db.save_dhcp_fingerprint(mac,fp); saved_fingerprints[mac]=fp
                        print('[DHCP] Recorded request fingerprint',fp['id'],flush=True)
                db.set_runtime('identity',{'mdns':mdns_state,'dhcp_captured':len(fingerprints),'dhcp_saved':len(saved_fingerprints)})
                if capture:
                    db.set_protocol_stats(traffic_monitor.get_protocol_totals()); db.set_recent_packets(recent_packets)
                else:
                    db.set_protocol_stats({}); db.set_recent_packets([])
                db.set_runtime('heartbeat',{'at':datetime.now().isoformat(),'interval':cfg['scan_interval'],'capture':capture,'subnet':subnet,'interface':cfg['interface'],'observed':live,'error':None if subnet else 'No eligible subnet'})
                if now-cleaned>3600: db.cleanup(cfg['retention_days']); cleaned=now
                print(f'[scanner] {live} freshly observed, {len(devices)} inventory candidates; capture={capture}')
            except Exception as exc:
                traceback.print_exc(); db.set_runtime('heartbeat',{'at':datetime.now().isoformat(),'interval':cfg['scan_interval'],'capture':False,'error':str(exc)[:200]})
            time.sleep(max(1,cfg['scan_interval']-(time.monotonic()-start)))
    except KeyboardInterrupt: pass
    finally:
        if mdns: mdns.close()
        identity.close(); traffic_monitor.stop_capture(); db.set_runtime('heartbeat',{'at':None,'capture':False,'error':'Scanner stopped'})

if __name__=='__main__': main()
