# Basic Network Sniffer | CodeAlpha Task 1

Python IPv4 packet inspection project. It shows the source and destination IP addresses, TCP/UDP ports, transport protocol, IP packet size and application payload length. A synthetic mode shows bounded payload previews without exposing anyone's private traffic.

## Run on macOS / Linux

No dependency is needed for the demonstration:

```bash
python3 sniffer.py --demo --payload
python3 -m unittest -v
```

For authorized live capture, create an environment, install Scapy, and choose your own interface:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
# macOS: list interfaces
ifconfig
# Linux: list interfaces using `ip link`
# Replace en0 with the correct interface (e.g. lo0 on Mac, lo on Linux).
sudo .venv/bin/python sniffer.py --live --iface en0 --count 10 --timeout 20
```

Only capture on a device/network you own or have explicit permission to monitor. Live capture requires privileges; it reports lengths but never displays or saves payload contents. To generate traffic for a local demo, open a website on your own machine or ping your own loopback (`ping -c 3 127.0.0.1` while capturing on lo0/lo). Stop with Ctrl+C or let the timeout finish.

## Packet structure and observations

The IPv4 header stores source/destination addresses, protocol and total length. TCP includes ports and a variable header; UDP has an eight-byte header; ICMP carries diagnostic messages. The parser separates these headers from the remaining transport payload. In the supplied demo, UDP carries `hello lab` (9 bytes), TCP carries `demo message` (12 bytes), and ICMP carries `ping` (4 bytes). The sample IP addresses are reserved for documentation. Demo packets are constructed for parsing practice, not transmitted and not checksum-validated.

TCP is connection-oriented; UDP sends datagrams; ICMP is used for network diagnostics. Encrypted traffic is not decrypted. This project is limited to IPv4, does not reassemble fragments or TCP streams, and is not a full protocol analyzer. No packet data is stored by the live capture.

## Validation

`sample_output.txt` and `test_results.txt` contain actual synthetic-mode output and unit-test results from the build environment. Scapy live mode requires a local installation and capture permission and has not been tested in that environment. Run it locally before recording the demonstration; do not publish real packet captures or private network details.

## Files

- `sniffer.py` — parser, demo and live mode
- `requirements.txt` — live mode dependency
- `test_sniffer.py` — offline parser tests
- `sample_output.txt`, `test_results.txt` — generated evidence
