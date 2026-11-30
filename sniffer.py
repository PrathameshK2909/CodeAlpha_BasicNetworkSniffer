#!/usr/bin/env python3
"""IPv4 packet inspector for synthetic examples and authorized local captures."""
import argparse
import socket
import struct
from collections import Counter


def parse_ipv4(data):
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 15) * 4
    total = struct.unpack_from('!H', data, 2)[0]
    if ihl < 20 or total < ihl or len(data) < ihl:
        return None
    proto = data[9]
    src, dst = socket.inet_ntoa(data[12:16]), socket.inet_ntoa(data[16:20])
    body = data[ihl:min(total, len(data))]
    flags_offset = struct.unpack_from('!H', data, 6)[0]
    name = {6: 'TCP', 17: 'UDP', 1: 'ICMP'}.get(proto, f'IP-{proto}')
    sport = dport = None
    payload = None
    if not flags_offset & 0x3fff:  # do not interpret fragmented transport data
        if proto == 6 and len(body) >= 20:
            offset = (body[12] >> 4) * 4
            if 20 <= offset <= len(body):
                sport, dport = struct.unpack_from('!HH', body)
                payload = body[offset:]
        elif proto == 17 and len(body) >= 8:
            sport, dport, size = struct.unpack_from('!HHH', body)
            if size >= 8:
                payload = body[8:min(size, len(body))]
        elif proto == 1 and len(body) >= 8:
            payload = body[8:]
    return dict(src=src, dst=dst, protocol=name, sport=sport, dport=dport,
                ip_bytes=total, payload=payload)


def demo_packets():
    def ip(proto, body):
        return struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(body), 1, 0, 64,
                           proto, 0, socket.inet_aton('192.0.2.10'),
                           socket.inet_aton('198.51.100.20')) + body
    text = b'hello lab'
    yield ip(17, struct.pack('!HHHH', 50000, 9000, 8+len(text), 0)+text)
    yield ip(6, struct.pack('!HHIIBBHHH', 50001, 8080, 0, 0, 0x50, 0x18, 4096, 0, 0)+b'demo message')
    yield ip(1, b'\x08\x00\x00\x00\x00\x01\x00\x01'+b'ping')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    source = p.add_mutually_exclusive_group()
    source.add_argument('--demo', action='store_true', help='synthetic packets (default)')
    source.add_argument('--live', action='store_true', help='authorized local IPv4 capture using Scapy')
    p.add_argument('--iface', help='local interface, required in live mode')
    p.add_argument('--count', type=int, default=10)
    p.add_argument('--timeout', type=int, default=20)
    p.add_argument('--payload', action='store_true', help='show at most 32 bytes of synthetic payload only')
    a = p.parse_args()
    if a.count < 1 or a.timeout < 1:
        p.error('count and timeout must be positive')
    if a.live and (not a.iface or a.payload):
        p.error('live mode requires --iface; payload content is disabled for privacy')
    counts = Counter()
    def display(raw):
        r = parse_ipv4(raw)
        if r is None:
            return
        counts[r['protocol']] += 1
        src = r['src'] + (f":{r['sport']}" if r['sport'] is not None else '')
        dst = r['dst'] + (f":{r['dport']}" if r['dport'] is not None else '')
        payload = r['payload']
        size = len(payload) if payload is not None else 'unavailable'
        print(f"{r['protocol']:5} {src} -> {dst} | IP bytes={r['ip_bytes']} | payload bytes={size}")
        if a.payload and payload is not None:
            print('  payload preview:', repr(payload[:32]))
    if a.live:
        try:
            from scapy.all import IP, sniff
        except ImportError:
            p.exit(1, 'Install Scapy: python3 -m pip install -r requirements.txt\n')
        print('Authorized live capture; payload contents not displayed or saved.')
        try:
            sniff(iface=a.iface, lfilter=lambda pkt: IP in pkt,
                  prn=lambda pkt: display(bytes(pkt[IP])), store=False,
                  count=a.count, timeout=a.timeout)
        except (OSError, ValueError) as exc:
            p.exit(1, f'Capture failed: {exc}\nCheck interface and permissions.\n')
    else:
        print('Synthetic demo (not a live capture)')
        for i, raw in enumerate(demo_packets()):
            if i >= a.count:
                break
            display(raw)
    print('Summary:', ', '.join(f'{k}={v}' for k,v in sorted(counts.items())) or 'no IPv4 packets')

if __name__ == '__main__':
    main()
