from scapy.all import DNS, DNSQR, IP, TCP, UDP, Raw, wrpcap

BASE_TIME = 1792055700.0


def _stamp(packet, offset):
    packet.time = BASE_TIME + offset
    return packet


def demo_packets():
    packets = []
    for index in range(14):
        packets.append(_stamp(IP(src="203.0.113.9", dst="192.0.2.30") / TCP(sport=40000 + index, dport=22, flags="S"), index * 0.2))
    for port in (4444, 6667, 31337):
        packets.append(_stamp(IP(src="203.0.113.9", dst="192.0.2.30") / TCP(sport=41000, dport=port, flags="S"), 5))
    for name in ("example.org", "updates.example.com"):
        packets.append(_stamp(IP(src="192.0.2.10", dst="192.0.2.53") / UDP(sport=53000, dport=53) / DNS(rd=1, qd=DNSQR(qname=name)), 6))
    for index in range(20):
        packets.append(_stamp(IP(src="192.0.2.10", dst="198.51.100.20") / TCP(sport=50000, dport=443, flags="A") / Raw(b"x" * 200), 7 + index))
    return packets


def spike_packets():
    packets = demo_packets()
    for minute in range(1, 4):
        for index in range(5):
            packets.append(_stamp(IP(src="192.0.2.50", dst="198.51.100.80") / TCP(sport=51000, dport=443, flags="A") / Raw(b"y" * 1000), minute * 60 + index))
    for index in range(950):
        packets.append(_stamp(IP(src="192.0.2.50", dst="198.51.100.80") / TCP(sport=51000, dport=443, flags="A") / Raw(b"z" * 1400), 300 + index * 0.05))
    return packets


def write_capture(path, packets):
    wrpcap(path, packets)
    return path
