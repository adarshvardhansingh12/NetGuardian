import sys, unittest, tempfile, importlib.util
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import Future
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scanner'))
import dhcp_identity, identity, scanner, alerts, db, mdns_identity

class WeekTests(unittest.TestCase):
    def test_dhcp_request_metadata(self):
        f=dhcp_identity.fingerprint([('message-type',3),('param_req_list',[1,3,6,15]),('vendor_class_id',b'MSFT 5.0'),('hostname',b'PRIVATE'),('client_id',b'PRIVATE')])
        self.assertEqual(f['options'],'1,3,6,15');self.assertEqual(f['vendor_class'],'MSFT 5.0');self.assertNotIn('PRIVATE',str(f))
    def test_dhcp_nonrequest_ignored(self): self.assertIsNone(dhcp_identity.fingerprint([('message-type',2),('param_req_list',[1])]))
    def test_dhcp_database_preserves_trust(self):
        with tempfile.TemporaryDirectory() as td, patch.object(db,'DB_PATH',Path(td)/'db'):
            db.init_db(); mac='02:00:00:00:00:01';db.upsert_device(mac,'192.168.1.2');db.mark_as_baseline(mac)
            db.save_dhcp_fingerprint(mac,{'id':'example','options':'1','vendor_class':''}); db.init_db()
            self.assertIn('example',db.get_all_devices()[0]['dhcp_fingerprint']);self.assertTrue(db.is_baseline_device(mac))
    def test_mdns_enrichment(self):
        r=identity.IdentityResolver();self.addCleanup(r.close)
        d={'mac':'02:00:00:00:00:01','ip':'192.168.1.2','evidence':'active'}
        with patch.object(scanner,'lookup_vendor',return_value='unknown'),patch.object(r.pool,'submit') as submit:
            r.enrich([d],{'192.168.1.2':'test.local'});self.assertEqual(d['hostname'],'test.local');submit.assert_not_called()
    def test_discord_validation(self):
        self.assertTrue(alerts.valid_webhook('https://discord.com/api/webhooks/123/abc'))
        self.assertFalse(alerts.valid_webhook('https://example.com/api/webhooks/123/abc'))
    def test_notification_threshold_and_privacy(self):
        with patch.object(alerts,'send_discord_alert',return_value='sent') as ds, patch.object(alerts,'send_email_alert',return_value='sent') as em:
            cfg={'discord_min':'medium','email_min':'critical'}
            self.assertEqual(alerts.deliver('QUIET_HOURS','low',cfg),{'Discord':'below threshold','Email':'below threshold'})
            self.assertEqual(alerts.deliver('ML_ANOMALY','medium',cfg),{'Discord':'sent','Email':'below threshold'})
            self.assertIn('ML_ANOMALY',ds.call_args.args[0]);em.assert_not_called()
            self.assertEqual(alerts.deliver('TEST','critical',cfg),{'Discord':'sent','Email':'sent'})
    @unittest.skipUnless(importlib.util.find_spec('scapy'),'Scapy missing')
    def test_real_dhcp_packet(self):
        from scapy.all import Ether,IP,UDP,BOOTP,DHCP
        mac='02:00:00:00:00:01';pkt=Ether(src=mac,dst='ff:ff:ff:ff:ff:ff')/IP(src='0.0.0.0',dst='255.255.255.255')/UDP(sport=68,dport=67)/BOOTP(op=1,chaddr=bytes.fromhex(mac.replace(':','')))/DHCP(options=[('message-type','request'),('param_req_list',[1,3,6]),'end'])
        self.assertEqual(dhcp_identity.from_packet(pkt)[0],mac)
    @unittest.skipUnless(importlib.util.find_spec('flask'),'Flask missing')
    def test_ws_origin(self):
        from dashboard.app import websocket_origin_allowed
        self.assertTrue(websocket_origin_allowed('http://localhost:5000','localhost:5000'))
        self.assertFalse(websocket_origin_allowed('http://evil.example','localhost:5000'))
        self.assertFalse(websocket_origin_allowed(None,'localhost:5000'))
