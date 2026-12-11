import os
import tempfile
import unittest

from network_forensics import PacketCaptureError, analyze_pcap
from tests.pcap_fixtures import demo_packets, spike_packets, write_capture


class PacketCaptureAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.temp_dir.cleanup()

    def path(self, name):
        return os.path.join(self.temp_dir.name, name)

    def test_flows_syn_bursts_uncommon_ports_and_dns_are_reported(self):
        count, summary, events = analyze_pcap(write_capture(self.path("demo.pcap"), demo_packets()))
        self.assertEqual(count, 39)
        syn = [e for e in events if e["event_type"] == "network_flow" and e["severity"] == "high"]
        self.assertEqual(len(syn), 0)
        flows_to_22 = [e for e in events if e.get("destination_port") == 22]
        self.assertEqual(len(flows_to_22), 14)
        uncommon = sorted(e["destination_port"] for e in events if e["details"].get("uncommon_port"))
        self.assertEqual(uncommon, [4444, 6667, 31337])
        self.assertTrue(all(e["severity"] == "low" for e in events if e["details"].get("uncommon_port")))
        dns = sorted(e["details"]["domain"] for e in events if e["event_type"] == "dns_query")
        self.assertEqual(dns, ["example.org", "updates.example.com"])
        self.assertEqual(summary["unique_dns_queries"], 2)
        self.assertFalse(any(e["event_type"] == "traffic_volume_spike" for e in events))

    def test_repeated_syns_in_one_flow_are_high_severity(self):
        from scapy.all import IP, TCP
        packets = [IP(src="203.0.113.9", dst="192.0.2.30") / TCP(sport=40000, dport=22, flags="S") for _ in range(12)]
        _, _, events = analyze_pcap(write_capture(self.path("syn.pcap"), packets))
        self.assertEqual(events[0]["severity"], "high")
        self.assertEqual(events[0]["details"]["syn_attempts"], 12)

    def test_capture_with_traffic_spike_is_analyzed(self):
        count, summary, events = analyze_pcap(write_capture(self.path("spike.pcap"), spike_packets()))
        self.assertEqual(count, 39 + 15 + 950)
        spikes = [e for e in events if e["event_type"] == "traffic_volume_spike"]
        self.assertEqual(len(spikes), 1)
        spike = spikes[0]
        self.assertEqual((spike["source_ip"], spike["destination_ip"]), ("192.0.2.50", "198.51.100.80"))
        self.assertGreaterEqual(spike["details"]["bytes"], 1_000_000)
        self.assertEqual(spike["severity"], "medium")
        self.assertIn("1,", spike["summary"])
        flow = next(e for e in events if e["event_type"] == "network_flow" and e["source_ip"] == "192.0.2.50")
        self.assertTrue(flow["details"]["traffic_spike"])
        self.assertEqual(flow["severity"], "medium")

    def test_invalid_and_empty_captures_raise_clear_errors(self):
        bogus = self.path("bogus.pcap")
        with open(bogus, "wb") as handle:
            handle.write(b"this is not a capture")
        with self.assertRaises(PacketCaptureError):
            analyze_pcap(bogus)
        with self.assertRaises(PacketCaptureError):
            analyze_pcap(write_capture(self.path("empty.pcap"), []))
        with self.assertRaises(PacketCaptureError):
            analyze_pcap(self.path("missing.pcap"))


if __name__ == "__main__":
    unittest.main()
