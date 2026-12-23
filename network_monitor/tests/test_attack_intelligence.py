import importlib.util
import ipaddress
import unittest

@unittest.skipUnless(importlib.util.find_spec('scapy'), 'Scapy not installed')
class PacketIntelligenceTests(unittest.TestCase):
    def test_capture_collects_ports_for_port_scan_heuristic(self):
        from scapy.all import Ether, IP, TCP
        import sys
        from pathlib import Path
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scanner'))
        import traffic_monitor
        traffic_monitor._local_network = ipaddress.IPv4Network('192.168.1.0/24')
        with traffic_monitor._lock:
            traffic_monitor._scan_observations.clear()
            traffic_monitor._recent_packets.clear()
        for port in range(20, 45):
            packet = Ether(src='02:00:00:00:00:01', dst='02:00:00:00:00:02') / IP(src='192.168.1.10', dst='192.168.1.1') / TCP(sport=50000, dport=port, flags='S')
            traffic_monitor._handle_packet(packet)
        observations = traffic_monitor.get_and_reset_scan_observations()
        self.assertEqual(len(observations), 1)
        self.assertEqual(observations[0]['unique_dst_ports'], 25)
        self.assertEqual(observations[0]['packets'], 25)
        packets = traffic_monitor.get_and_reset_recent_packets()
        self.assertEqual(len(packets), 25)
        self.assertEqual(packets[0]['src_port'], 50000)
        self.assertEqual(packets[0]['dst_port'], 20)
        self.assertEqual(packets[0]['tcp_flags'], 'S')

if __name__ == '__main__':
    unittest.main()
