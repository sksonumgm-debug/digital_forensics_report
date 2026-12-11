import os
import unittest

from analyzer import analyze_evidence, parse_evidence
from tests.support import SAMPLE_CSV


class LogAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.events = parse_evidence(SAMPLE_CSV, "sample_evidence.csv")
        self.findings = analyze_evidence(self.events)

    def test_sample_evidence_matches_the_documented_demonstration_findings(self):
        self.assertEqual(len(self.findings), 17)
        by_ip = {}
        for finding in self.findings:
            by_ip.setdefault(finding["source_ip"], []).append(finding)
        failed = by_ip["198.51.100.25"]
        self.assertEqual([f["severity"] for f in failed], ["high"] * 5)
        self.assertIn("Repeated failed-login activity (5 events)", failed[0]["summary"])
        probing = by_ip["203.0.113.9"]
        self.assertEqual([f["severity"] for f in probing], ["high"] * 10)
        self.assertTrue(all("10 distinct destination ports" in " ".join(f["details"]["reasons"]) for f in probing))
        transfer = next(f for f in self.findings if f["event_type"] == "file_transfer")
        self.assertEqual(transfer["severity"], "medium")
        self.assertTrue(transfer["details"]["rule_flagged"])
        self.assertTrue(transfer["details"]["model_flagged"])
        self.assertAlmostEqual(transfer["details"]["model"]["anomaly_score"], 0.7729, places=4)
        normal = next(f for f in self.findings if f["event_type"] == "login" and f["status"] == "success")
        self.assertEqual(normal["severity"], "medium")
        self.assertFalse(normal["details"]["rule_flagged"])
        model = normal["details"]["model"]
        self.assertAlmostEqual(model["anomaly_score"], 0.6513, places=4)
        self.assertAlmostEqual(model["threshold"], 0.6391, places=4)
        self.assertAlmostEqual(model["feature_contributions"]["port"], 0.1174, places=4)
        self.assertAlmostEqual(model["feature_contributions"]["bytes"], 0.0364, places=4)
        self.assertEqual(model["contamination"], 0.10)

    def test_vectorised_contributions_equal_per_event_recomputation(self):
        from sklearn.ensemble import IsolationForest
        rows = [[float(e["bytes"]), float(e["port"])] for e in self.events]
        model = IsolationForest(contamination=0.10, random_state=42).fit(rows)
        medians = [sorted(r[c] for r in rows)[len(rows) // 2] for c in range(2)]
        for index, finding in enumerate(self.findings):
            model_details = finding["details"]["model"]
            if not model_details:
                continue
            score = -model.score_samples([rows[index]])[0]
            for column, name in enumerate(("bytes", "port")):
                baseline = list(rows[index])
                baseline[column] = medians[column]
                expected = score - (-model.score_samples([baseline])[0])
                self.assertAlmostEqual(model_details["feature_contributions"][name], expected, places=12)

    def test_contamination_changes_model_flags_and_is_validated(self):
        low = sum(f["details"]["model_flagged"] for f in analyze_evidence(self.events, 0.01))
        high = sum(f["details"]["model_flagged"] for f in analyze_evidence(self.events, 0.20))
        self.assertLess(low, high)
        for invalid in (0.0, 0.5, -1):
            with self.assertRaises(ValueError):
                analyze_evidence(self.events, invalid)

    def test_model_is_skipped_for_small_or_uniform_inputs(self):
        findings = analyze_evidence(self.events[:5])
        self.assertTrue(all(f["details"]["model"] is None for f in findings))
        self.assertEqual([f["severity"] for f in findings], ["info", "low", "low", "low", "low"])

    def test_plain_text_logs_are_classified(self):
        path = os.path.join(os.path.dirname(SAMPLE_CSV), "tests", "_auth.log")
        try:
            with open(path, "w", encoding="utf-8") as handle:
                handle.write("2026-10-13 08:00:00 sshd: Failed password for root from 198.51.100.7\n")
                handle.write("2026-10-13 08:00:05 sshd: Accepted password for alice from 192.0.2.4\n")
                handle.write("2026-10-13 08:01:00 ids: nmap SYN scan detected from 203.0.113.50\n")
            events = parse_evidence(path, "auth.log")
        finally:
            os.remove(path)
        self.assertEqual([e["event_type"] for e in events], ["failed_login", "successful_login", "possible_port_scan"])
        self.assertEqual(events[0]["username"], "root")
        self.assertEqual(events[0]["source_ip"], "198.51.100.7")
        findings = analyze_evidence(events)
        self.assertEqual([f["severity"] for f in findings], ["low", "info", "high"])


if __name__ == "__main__":
    unittest.main()
