"""Hourly history: real SQLite aggregation, missing data and authenticated API."""
import base64
from datetime import datetime, timedelta
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'scanner'))
sys.path.insert(0, str(ROOT))
import db

MAC = '02:00:00:00:00:01'
OTHER = '02:00:00:00:00:02'
NOW = datetime(2026, 12, 20, 11, 37, 0)


class HourlyTrafficDB(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        scope = patch.object(db, 'DB_PATH', Path(tmp.name) / 'hourly.db')
        scope.start()
        self.addCleanup(scope.stop)
        db.init_db()
        db.upsert_device(MAC, '192.0.2.10', 'Test laptop')
        db.upsert_device(OTHER, '192.0.2.11', 'Test phone')

    def insert(self, mac, stamp, byte_count, packet_count, valid=1):
        with db.get_connection() as conn:
            conn.execute("""INSERT INTO connection_log
                (mac, ip, timestamp, bytes_transferred, packets, unique_dests, valid_capture)
                VALUES (?, ?, ?, ?, ?, 1, ?)""",
                (mac, '192.0.2.10', stamp.isoformat(), byte_count, packet_count, valid))

    def test_aggregation_and_device_isolation(self):
        previous = NOW.replace(hour=10, minute=1)
        self.insert(MAC, previous, 100, 10)
        self.insert(MAC, previous+timedelta(minutes=5), 200, 20)
        self.insert(OTHER, previous, 9999, 999)
        self.insert(MAC, NOW, 50, 5)
        result = db.device_hourly_traffic(MAC, NOW)
        self.assertEqual(len(result['buckets']),24)
        self.assertEqual(result['buckets'][-2]['bytes'],300)
        self.assertEqual(result['buckets'][-2]['packets'],30)
        self.assertEqual(result['buckets'][-2]['samples'],2)
        self.assertEqual(result['buckets'][-1]['bytes'],50)
        self.assertEqual(result['summary'], {
            'total_bytes':350, 'total_packets':35, 'observed_hours':2,
            'samples':3, 'peak_hour':'2026-12-20T10:00', 'peak_bytes':300
        })
        self.assertEqual(db.device_hourly_traffic(OTHER,NOW)['summary']['total_bytes'],9999)

    def test_missing_zero_and_invalid(self):
        self.insert(MAC, NOW-timedelta(hours=1), 5000, 300, valid=0)
        self.insert(MAC, NOW, 0, 0)
        result = db.device_hourly_traffic(MAC,NOW)
        self.assertIsNone(result['buckets'][-2]['bytes'])
        self.assertEqual(result['buckets'][-2]['samples'],0)
        self.assertEqual(result['buckets'][-1]['bytes'],0)
        self.assertEqual(result['buckets'][-1]['samples'],1)
        self.assertTrue(result['buckets'][-1]['partial'])

    def test_date_boundary_old_future_excluded(self):
        start = NOW.replace(minute=0) - timedelta(hours=23)
        self.insert(MAC, start-timedelta(microseconds=1), 9999, 99)
        self.insert(MAC, start, 111, 1)
        self.insert(MAC, NOW+timedelta(seconds=1), 9999, 99)
        report = db.device_hourly_traffic(MAC,NOW)
        self.assertEqual(report['start'],'2026-12-19T12:00')
        self.assertEqual(report['buckets'][0]['start'],'2026-12-19T12:00')
        self.assertEqual(report['buckets'][0]['bytes'],111)
        self.assertEqual(report['summary']['total_bytes'],111)

    def test_empty_known_device_and_unknown(self):
        self.assertIsNone(db.device_hourly_traffic('02:00:00:00:00:09',NOW))
        report = db.device_hourly_traffic(MAC,NOW)
        self.assertTrue(all(b['bytes'] is None for b in report['buckets']))
        self.assertEqual(report['summary']['observed_hours'],0)
        self.assertIsNone(report['summary']['peak_hour'])


@unittest.skipUnless(importlib.util.find_spec('flask'), 'Flask not installed')
class HourlyTrafficAPI(unittest.TestCase):
    def setUp(self):
        from dashboard import app as module
        self.module = module
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        scope = patch.object(module.db, 'DB_PATH', Path(temp.name)/'test.db')
        scope.start(); self.addCleanup(scope.stop)
        env = patch.dict(os.environ, {'NETGUARDIAN_PASSWORD':'hourly-test-password'})
        env.start(); self.addCleanup(env.stop)
        module.db.init_db(); module.db.upsert_device(MAC, '192.0.2.10', 'Test laptop')
        module.db.log_connection(MAC,'192.0.2.10',1234,12,2,valid_capture=True)
        self.client=module.app.test_client()
        self.headers={'Authorization':'Basic '+base64.b64encode(b'admin:hourly-test-password').decode()}
        self.url='/api/device-hourly/'+MAC

    def test_authenticated_payload(self):
        response=self.client.get(self.url,headers=self.headers)
        self.assertEqual(response.status_code,200)
        self.assertEqual(response.json['summary']['total_bytes'],1234)
        self.assertEqual(response.json['mode'],'live')
        self.assertEqual(len(response.json['buckets']),24)

    def test_auth_invalid_and_unknown(self):
        self.assertEqual(self.client.get(self.url).status_code,401)
        self.assertEqual(self.client.get('/api/device-hourly/wrong',headers=self.headers).status_code,400)
        self.assertEqual(self.client.get('/api/device-hourly/02:00:00:00:00:09',headers=self.headers).status_code,404)


if __name__ == '__main__':
    unittest.main()
