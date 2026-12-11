"""Build the demonstration evidence used in the report (Table 4.2) into a directory.

    python -m experiments.demo_evidence <output-directory>
"""
import os
import shutil
import sys

from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap

from tests.disk_fixtures import build_partitioned_fat_image

START = 1792056600.0
ATTACKER, SERVER, WORKSTATION, RESOLVER = "203.0.113.9", "192.0.2.30", "192.0.2.10", "192.0.2.53"


def _at(packet, offset):
    packet.time = START + offset
    return packet


def sample_capture_packets():
    packets = [
        _at(IP(src=ATTACKER, dst=SERVER) / TCP(sport=45555, dport=22, flags="S"), index * 0.5)
        for index in range(14)
    ]
    packets += [
        _at(IP(src=ATTACKER, dst=SERVER) / TCP(sport=45556 + offset, dport=port, flags="S"), 10 + offset)
        for offset, port in enumerate((4444, 6667, 31337))
    ]
    for offset, name in enumerate(("intranet.example.org", "updates.example.com", "mail.example.net",
                                   "updates.example.com", "cdn.example.org")):
        packets.append(_at(IP(src=WORKSTATION, dst=RESOLVER) / UDP(sport=53530, dport=53)
                           / DNS(rd=1, qd=DNSQR(qname=name)), 20 + offset))
    packets += [
        _at(IP(src=WORKSTATION, dst="198.51.100.20") / TCP(sport=50443, dport=443, flags="PA") / Raw(b"h" * 1152), 30 + index * 0.1)
        for index in range(300)
    ]
    packets += [
        _at(IP(src=WORKSTATION, dst="198.51.100.21") / TCP(sport=58443, dport=8443, flags="PA") / Raw(b"s" * 600), 70 + index * 0.2)
        for index in range(75)
    ]
    packets += [
        _at(IP(src=WORKSTATION, dst="198.51.100.66") / UDP(sport=49001, dport=9001) / Raw(b"u" * 289), 90 + index)
        for index in range(10)
    ]
    return packets


def spike_capture_packets():
    packets = [
        _at(IP(src=WORKSTATION, dst="198.51.100.20") / TCP(sport=50444, dport=443, flags="PA") / Raw(b"b" * 400), minute * 60 + index)
        for minute in range(1, 4) for index in range(10)
    ]
    packets.append(_at(IP(src=WORKSTATION, dst=RESOLVER) / UDP(sport=53531, dport=53) / DNS(rd=1, qd=DNSQR(qname="files.example.net")), 250))
    packets += [
        _at(IP(src=WORKSTATION, dst="198.51.100.99") / TCP(sport=51515, dport=443, flags="PA") / Raw(b"x" * 1360), 300 + index * 0.04)
        for index in range(930)
    ]
    return packets


def build(directory):
    os.makedirs(directory, exist_ok=True)
    shutil.copyfile(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "sample_evidence.csv"),
                    os.path.join(directory, "sample_evidence.csv"))
    wrpcap(os.path.join(directory, "sample_capture.pcap"), sample_capture_packets())
    wrpcap(os.path.join(directory, "spike_capture.pcap"), spike_capture_packets())
    image = build_partitioned_fat_image(directory)
    os.replace(image, os.path.join(directory, "usb_stick_demo.dd"))
    return sorted(os.listdir(directory))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    for name in build(sys.argv[1]):
        path = os.path.join(sys.argv[1], name)
        print(f"{name}\t{os.path.getsize(path)} bytes")
