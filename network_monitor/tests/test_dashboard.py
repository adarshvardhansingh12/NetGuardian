import os, sys, tempfile, unittest, base64, importlib.util
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
@unittest.skipUnless(importlib.util.find_spec('flask'), 'Flask not installed')
class Dashboard(unittest.TestCase):
    def setUp(self):
        from dashboard import app as module
        self.module=module;self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        old=module.db.DB_PATH;module.db.DB_PATH=Path(self.tmp.name)/'test.db';self.addCleanup(setattr,module.db,'DB_PATH',old)
        old=module.settings.PATH;module.settings.PATH=Path(self.tmp.name)/'settings.json';self.addCleanup(setattr,module.settings,'PATH',old)
        from unittest.mock import patch
        env=patch.dict(os.environ,{'NETGUARDIAN_PASSWORD':'test-only-password'});env.start();self.addCleanup(env.stop)
        module.db.init_db();self.client=module.app.test_client();self.headers={'Authorization':'Basic '+base64.b64encode(b'admin:test-only-password').decode(),'X-NetGuardian-Request':'1'}
    def test_unauthorized(self): self.assertEqual(self.client.get('/api/devices').status_code,401)
    def test_authenticated_dashboard(self):
        for route in ['/','/api/status','/api/devices','/api/history','/api/traffic','/api/alerts','/api/settings','/api/attack-intelligence','/api/threat-intel']:
            self.assertEqual(self.client.get(route,headers=self.headers).status_code,200,route)
    def test_csrf(self): self.assertEqual(self.client.post('/api/alerts/ack-all',headers={'Authorization':self.headers['Authorization']}).status_code,403)
    def test_settings(self):
        self.assertEqual(self.client.post('/api/settings',headers=self.headers,json={'scan_interval':0}).status_code,400)
        self.assertEqual(self.client.post('/api/settings',headers=self.headers,json={'scan_interval':60}).status_code,200)
    def test_threat_intel_api(self):
        response=self.client.post('/api/threat-intel',headers=self.headers,json={'ip':'203.0.113.10','source':'Test feed','severity':'high','notes':'test'})
        self.assertEqual(response.status_code,201)
        self.assertEqual(self.client.get('/api/attack-intelligence',headers=self.headers).json['summary']['active_indicators'],1)
        self.assertEqual(self.client.post('/api/threat-intel',headers=self.headers,json={'ip':'not-an-ip'}).status_code,400)
        self.assertEqual(self.client.post('/api/threat-intel',headers=self.headers,json={'ip':'2001:db8::1'}).status_code,400)
        indicator=response.json
        self.assertEqual(self.client.delete(f"/api/threat-intel/{indicator['id']}",headers=self.headers).status_code,200)

    def test_incident_detail_enrichment(self):
        self.module.db.create_alert('02:00:00:00:00:01','192.0.2.1','IP_MAC_CONFLICT','Conflict example',details={'destination_ip':'192.0.2.1','observed_macs':['02:00:00:00:00:01','02:00:00:00:00:02']})
        data=self.client.get('/api/attack-intelligence',headers=self.headers).json
        self.assertEqual(data['incidents'][0]['category'],'Network identity')
        self.assertTrue(data['incidents'][0]['mitigation'])

    def test_reports(self):
        self.module.db.create_alert('02:00:00:00:00:01','192.0.2.1','TEST','Example alert')
        self.assertIn(b'Example alert',self.client.get('/report.csv',headers=self.headers).data);self.assertIn(b'mitigation_steps',self.client.get('/report.csv',headers=self.headers).data)
        self.assertTrue(self.client.get('/report.pdf',headers=self.headers).data.startswith(b'%PDF'))
