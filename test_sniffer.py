import unittest
from sniffer import demo_packets, parse_ipv4

class PacketTests(unittest.TestCase):
    def test_protocols(self):
        a,b,c = map(parse_ipv4, demo_packets())
        self.assertEqual([a['protocol'],b['protocol'],c['protocol']], ['UDP','TCP','ICMP'])
        self.assertEqual(a['src'], '192.0.2.10')
        self.assertEqual(a['dport'],9000)
        self.assertEqual(a['payload'],b'hello lab')
        self.assertEqual(b['payload'],b'demo message')
        self.assertEqual(c['payload'],b'ping')
    def test_bad_header(self):
        self.assertIsNone(parse_ipv4(b'bad'))
    def test_fragment(self):
        p = bytearray(next(demo_packets())); p[6] = 0x20
        self.assertIsNone(parse_ipv4(p)['payload'])

if __name__ == '__main__': unittest.main()
