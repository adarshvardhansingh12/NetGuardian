import os, sys, tempfile, unittest, random, time
from pathlib import Path
from datetime import datetime, timedelta
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scanner'))
import db, settings, detector, ml_detector, main

MAC='02:00:00:00:00:01'; IP='192.168.1.10'
class Core(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.old=db.DB_PATH;db.DB_PATH=Path(self.tmp.name)/'test.db';self.addCleanup(setattr,db,'DB_PATH',self.old)
        db.init_db();ml_detector._models.clear();self.cfg=settings.validate({'quiet_start':0,'quiet_end':0})
    def seed(self,n=60):
        rng=random.Random(17)
        for i in range(n):
            x=rng.randint(80000,120000);db.log_connection(MAC,IP,x,x//1000,4,valid_capture=True)
    def test_legacy_schema_migration(self):
        import sqlite3
        db.DB_PATH=Path(self.tmp.name)/'old.db';conn=sqlite3.connect(db.DB_PATH)
        conn.execute('CREATE TABLE connection_log(id INTEGER PRIMARY KEY, mac TEXT, ip TEXT, timestamp TEXT, bytes_transferred INTEGER)')
        conn.execute('CREATE TABLE known_devices(mac TEXT PRIMARY KEY, hostname TEXT, vendor TEXT, first_seen TEXT,last_seen TEXT,is_baseline INTEGER DEFAULT 0)')
        conn.execute('CREATE TABLE alerts(id INTEGER PRIMARY KEY,mac TEXT,ip TEXT,alert_type TEXT,message TEXT,timestamp TEXT,acknowledged INTEGER DEFAULT 0)')
        conn.commit();conn.close();db.init_db();db.log_connection(MAC,IP,100,1,1,valid_capture=True);self.assertEqual(len(db.get_feature_history(MAC)),1)
    def test_idempotent_schema(self): db.init_db();self.assertEqual(db.get_all_devices(),[])
    def test_history_filters_invalid_samples(self):
        self.seed(10);db.log_connection(MAC,IP,0,0,0);self.assertEqual(len(db.get_feature_history(MAC)),10)
    def test_device_update(self):
        self.assertTrue(db.upsert_device(MAC,IP,vendor='Test'));self.assertFalse(db.upsert_device(MAC,IP));self.assertEqual(db.get_all_devices()[0]['vendor'],'Test')
    def test_cache_does_not_refresh(self):
        db.upsert_device(MAC,IP);prev=db.get_all_devices()[0]['last_seen'];db.upsert_device(MAC,'192.168.1.99',evidence='cache');d=db.get_all_devices()[0];self.assertEqual(d['last_seen'],prev);self.assertEqual(d['last_ip'],IP)
    def test_cache_to_active(self):
        db.upsert_device(MAC,IP,evidence='cache');self.assertTrue(db.upsert_device(MAC,IP,evidence='active'))
    def test_merge_filters_unrelated_and_multicast(self):
        items=main.merge_devices([{'mac':MAC,'ip':IP},{'mac':'01:00:00:00:00:01','ip':IP},{'mac':'02:00:00:00:00:02','ip':'10.1.1.2'}],[{'mac':MAC,'ip':IP}],{},'192.168.1.0/24');self.assertEqual(items,[{'mac':MAC,'ip':IP,'evidence':'active'}])
    def test_traffic_only_discovery(self):
        items=main.merge_devices([],[],{MAC:{'ip':IP}},'192.168.1.0/24');self.assertEqual(items[0]['evidence'],'traffic')
    def test_settings_reject_bad_input(self):
        for val in [{'scan_interval':0},{'subnet':'8.8.8.0/24'},{'subnet':'192.168.0.0/16'},{'ml':'true'},{'unexpected':1}]:
            with self.assertRaises(ValueError): settings.validate(val)
    def test_cooldown(self):
        self.assertTrue(db.create_alert(MAC,IP,'TEST','first'));self.assertFalse(db.create_alert(MAC,IP,'TEST','second'));self.assertEqual(len(db.get_recent_alerts()),1)
    def test_spike_and_normal(self):
        self.seed();self.assertFalse(detector.run_all_checks(MAC,IP,False,110000,True,self.cfg));self.assertTrue(detector.run_all_checks(MAC,IP,False,5000000,True,self.cfg));self.assertFalse(detector.run_all_checks(MAC,IP,False,6000000,True,self.cfg))
    def test_no_capture_no_spike(self):
        self.seed();self.assertFalse(detector.run_all_checks(MAC,IP,False,5000000,False,self.cfg))
    def test_ml_warmup(self):
        self.seed(10);self.assertFalse(ml_detector.score(MAC,[90000,90,4,datetime.now().hour],self.cfg)['ready'])
    def test_ml_real_fit_and_score(self):
        self.seed();r=ml_detector.score(MAC,[90000,90,4,datetime.now().hour],self.cfg);self.assertTrue(r['ready']);self.assertIsInstance(r['score'],float)
    def test_ml_alert_on_extreme(self):
        self.seed();r,msg=ml_detector.check_ml_anomaly(MAC,IP,{'bytes':10000000,'packets':10000,'dests':60},self.cfg);self.assertTrue(r['ready']);self.assertTrue(r['is_anomaly']);self.assertTrue(msg)
    def test_protocol_snapshot_replaces_stale(self):
        db.set_protocol_stats({'DNS':100});db.set_protocol_stats({'HTTPS':200});self.assertEqual(db.get_protocol_stats(),{'HTTPS':200})
    def test_runtime_and_history(self):
        db.set_runtime('heartbeat',{'capture':True});self.assertEqual(db.get_runtime('heartbeat')['capture'],True);db.record_traffic(200,2,30);self.assertEqual(db.history()[0]['bytes'],200)
    def test_cycle_integrates(self):
        from unittest.mock import patch
        with patch.object(main.alerts,'dispatch'):
            n=main.process_cycle([{'mac':MAC,'ip':IP,'evidence':'active'}],{MAC:{'bytes':90000,'packets':90,'dests':4}},self.cfg,True,30)
        self.assertEqual(n,1);self.assertEqual(len(db.get_feature_history(MAC)),1);self.assertEqual(len(db.history()),1);self.assertEqual(db.get_runtime('ml')['devices'][MAC]['ready'],False)
    def test_trust(self):
        db.upsert_device(MAC,IP);db.mark_as_baseline(MAC);self.assertTrue(db.is_baseline_device(MAC))

    def test_threat_indicator_lifecycle(self):
        item=db.upsert_threat_indicator('203.0.113.77','Unit test feed','high','Test indicator')
        self.assertEqual(item['ip'],'203.0.113.77')
        self.assertEqual(len(db.get_threat_indicators()),1)
        self.assertTrue(db.deactivate_threat_indicator(item['id']))
        self.assertEqual(db.get_threat_indicators(),[])

    def test_port_scan_observation_creates_structured_incident(self):
        from unittest.mock import patch
        observation={'src_ip':'192.168.1.10','dst_ip':'192.168.1.1','mac':MAC,
                     'packets':30,'unique_dst_ports':22,'dst_ports':list(range(20,42))}
        with patch.object(main.alerts,'dispatch'):
            main.process_cycle([],{},self.cfg,True,30,scan_observations=[observation])
        alert=db.get_recent_alerts()[0]
        self.assertEqual(alert['alert_type'],'PORT_SCAN_SUSPECTED')
        import json
        details=json.loads(alert['details_json'])
        self.assertEqual(details['destination_ip'],'192.168.1.1')
        self.assertEqual(details['unique_destination_ports'],22)

    def test_threat_indicator_match_creates_incident(self):
        db.upsert_threat_indicator('203.0.113.88','Unit test feed','high','Test only')
        packet={'src_ip':'192.168.1.10','dst_ip':'203.0.113.88','src_mac':MAC,
                'src_port':50000,'dst_port':443,'transport':'TCP','size':1200}
        from unittest.mock import patch
        with patch.object(main.alerts,'dispatch'):
            main.process_cycle([],{},self.cfg,True,30,recent_packets=[packet])
        alert=db.get_recent_alerts()[0]
        self.assertEqual(alert['alert_type'],'MALICIOUS_IP_MATCH')
        import json
        details=json.loads(alert['details_json'])
        self.assertEqual(details['source_ip'],'192.168.1.10')
        self.assertEqual(details['indicator_source'],'Unit test feed')

    def test_port_scan_threshold_settings(self):
        with self.assertRaises(ValueError): settings.validate({'port_scan_unique_ports':2})
        with self.assertRaises(ValueError): settings.validate({'port_scan_min_packets':1})

    def test_cleanup(self):
        db.record_traffic(100,1,30);conn=db.get_connection();conn.execute('UPDATE traffic_history SET timestamp=?',((datetime.now()-timedelta(days=40)).isoformat(),));conn.commit();conn.close();db.cleanup(30);self.assertEqual(db.history(),[])
if __name__=='__main__': unittest.main()
