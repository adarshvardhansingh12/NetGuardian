import sys, unittest, types
from pathlib import Path
from unittest.mock import patch
from concurrent.futures import Future
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'scanner'))
import scanner, identity

class IdentityTests(unittest.TestCase):
    def test_registry(self):
        module=types.ModuleType('scapy.data')
        module.MANUFDB=types.SimpleNamespace(lookup=lambda mac: ('Example','Example Vendor'))
        with patch.dict(sys.modules,{'scapy.data':module}):
            self.assertEqual(scanner.lookup_vendor('00:11:22:33:44:55',False),'Example Vendor')
            self.assertEqual(scanner.lookup_vendor('02:11:22:33:44:55',False),'unknown')
    def test_unknown_fallback(self):
        module=types.ModuleType('scapy.data')
        module.MANUFDB=types.SimpleNamespace(lookup=lambda mac: (mac,mac))
        with patch.dict(sys.modules,{'scapy.data':module}):
            self.assertEqual(scanner.lookup_vendor('00:50:56:12:34:56',False),'VMware')
    def test_name_enrichment(self):
        r=identity.IdentityResolver(); self.addCleanup(r.close)
        d={'mac':'00:50:56:12:34:56','ip':'192.0.2.2','evidence':'active'}
        f=Future(); f.set_result('test-host.local')
        with patch.object(r.pool,'submit',return_value=f), patch.object(scanner,'lookup_vendor',return_value='VMware'):
            r.enrich([d]); self.assertEqual(d['hostname'],'unknown')
            r.enrich([d]); self.assertEqual(d['hostname'],'test-host.local'); self.assertEqual(d['vendor'],'VMware')
    def test_cache_no_name_query(self):
        r=identity.IdentityResolver(); self.addCleanup(r.close)
        with patch.object(r.pool,'submit') as submit, patch.object(scanner,'lookup_vendor',return_value='unknown'):
            r.enrich([{'mac':'00:50:56:12:34:56','ip':'192.0.2.2','evidence':'cache'}]); submit.assert_not_called()
