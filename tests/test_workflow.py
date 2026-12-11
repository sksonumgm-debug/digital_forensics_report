import csv
import io
import os
import re
import threading
import unittest
from unittest.mock import patch

from pypdf import PdfReader

import app as application
from database import (
    add_audit, connect, finish_backup_run, start_backup_run, get_audit_chain_heads, get_events, get_network_events,
    get_packet_captures,
)
from tests.disk_fixtures import build_partitioned_fat_image
from tests.pcap_fixtures import demo_packets, spike_packets, write_capture
from tests.support import SAMPLE_CSV, WorkspaceTestCase
from tests.test_disk_images import tsk_available


def text_of(response):
    return " ".join(response.get_data(as_text=True).split())


class CaseWorkflowTests(WorkspaceTestCase):
    def setUp(self):
        super().setUp()
        self.client = self.signed_in_client("investigator")
        self.case_id = self.new_case(self.client, "Demonstration case")

    def analyze(self):
        return self.client.post(
            f"/cases/{self.case_id}/analyze",
            data={"csrf_token": self.token(self.client, f"/cases/{self.case_id}")},
            follow_redirects=True,
        )

    def capture(self, name, packets):
        path = write_capture(os.path.join(self.temp_dir.name, name), packets)
        response = self.upload(self.client, self.case_id, "pcap", path, "/cases/{case_id}/pcap/upload")
        self.assertEqual(response.status_code, 302)
        self.wait_for_jobs()

    def test_end_to_end_case_keeps_labels_and_reports_consistent_counts(self):
        self.assertEqual(self.upload(self.client, self.case_id, "evidence", SAMPLE_CSV, "/cases/{case_id}/upload").status_code, 302)
        self.assertIn("processed 17 events", text_of(self.analyze()))
        events = get_events(application.DB_PATH, self.case_id)
        transfer = next(e for e in events if e["event_type"] == "file_transfer")
        normal = next(e for e in events if e["event_type"] == "login" and e["severity"] == "medium" and not e["details"]["rule_flagged"])
        for event, decision in ((transfer, "true_positive"), (normal, "false_positive")):
            response = self.post_json(self.client, self.case_id, f"/api/cases/{self.case_id}/feedback/event/{event['id']}", {"decision": decision, "note": "checked"})
            self.assertEqual(response.status_code, 200)
        self.assertEqual(response.get_json()["metrics"]["precision"], 0.5)

        self.assertIn("kept 2 analyst label(s)", text_of(self.analyze()))
        relabelled = {e["summary"]: e["feedback_decision"] for e in get_events(application.DB_PATH, self.case_id) if e["feedback_decision"]}
        self.assertEqual(sorted(relabelled.values()), ["false_positive", "true_positive"])
        self.assertEqual(relabelled[transfer["summary"]], "true_positive")

        self.capture("sample_capture.pcap", demo_packets())
        capture = get_packet_captures(application.DB_PATH, self.case_id)[0]
        self.assertEqual(capture["analysis_status"], "complete")
        self.assertEqual(capture["packet_count"], 39)
        network = get_network_events(application.DB_PATH, self.case_id)
        self.assertTrue(network)

        self.client.post(f"/cases/{self.case_id}/verify", data={"csrf_token": self.token(self.client, f"/cases/{self.case_id}")})
        page = text_of(self.client.get(f"/cases/{self.case_id}"))
        records = get_events(application.DB_PATH, self.case_id) + network
        review = sum(1 for e in records if e["severity"] in ("medium", "high"))
        self.assertIn(f"Review findings</span><strong>{review}</strong>", page.replace("> <", "><"))
        register = page.split("custody-register", 1)[1].split("</table>", 1)[0]
        self.assertEqual(register.count("Verified"), 2)
        self.assertNotIn("cdn.jsdelivr.net", page)
        self.assertIn("vendor/chart.umd.min.js", page)

        pdf = self.client.get(f"/cases/{self.case_id}/report")
        self.assertEqual(pdf.status_code, 200)
        pdf_text = " ".join(" ".join(page.extract_text() for page in PdfReader(io.BytesIO(pdf.data)).pages).split())
        self.assertIn(f"{review} medium/high review lead(s)", pdf_text)
        self.assertIn("authenticated accounts", pdf_text)
        self.assertNotIn("self-reported", pdf_text)
        self.assertIn("Isolation Forest contamination: 0.10", pdf_text)
        self.assertIn("INTEGRITY VERIFIED POST ANALYSIS", pdf_text)
        self.assertIn("Before = after", pdf_text)

        rows = list(csv.reader(io.StringIO(self.client.get(f"/cases/{self.case_id}/report.csv").data.decode("utf-8-sig"))))
        kinds = [row[0] for row in rows[1:]]
        self.assertEqual(kinds.count("finding"), 17)
        self.assertEqual(kinds.count("network"), len(network))
        self.assertIn("INTEGRITY_VERIFIED_POST_ANALYSIS", [row[4] for row in rows if row[0] == "custody"])
        with connect(application.DB_PATH) as conn:
            exported = conn.execute("SELECT COUNT(*) FROM custody_events WHERE action='REPORT_EXPORTED'").fetchone()[0]
        self.assertEqual(exported, 2)

    def test_capture_with_traffic_spike_is_analyzed_in_the_background(self):
        self.capture("spike_capture.pcap", spike_packets())
        capture = get_packet_captures(application.DB_PATH, self.case_id)[0]
        self.assertEqual(capture["analysis_status"], "complete", capture["last_error"])
        spikes = [e for e in get_network_events(application.DB_PATH, self.case_id) if e["event_type"] == "traffic_volume_spike"]
        self.assertEqual(len(spikes), 1)
        page = text_of(self.client.get(f"/cases/{self.case_id}"))
        self.assertIn("PCAP analysis", page)

    def test_non_capture_upload_is_rejected_without_a_record(self):
        path = os.path.join(self.temp_dir.name, "notes.pcap")
        with open(path, "w") as handle:
            handle.write("not a capture")
        response = self.upload(self.client, self.case_id, "pcap", path, "/cases/{case_id}/pcap/upload")
        self.assertIn("not a PCAP or PCAPNG", text_of(self.client.get(response.headers["Location"])))
        self.assertEqual(get_packet_captures(application.DB_PATH, self.case_id), [])
        self.assertEqual(os.listdir(application.UPLOAD_DIR), [])

    def test_capture_altered_before_analysis_is_not_analyzed(self):
        gate = threading.Event()
        application.IMAGE_WORKER.submit(gate.wait, 30)
        path = write_capture(os.path.join(self.temp_dir.name, "c.pcap"), demo_packets())
        self.upload(self.client, self.case_id, "pcap", path, "/cases/{case_id}/pcap/upload")
        capture = get_packet_captures(application.DB_PATH, self.case_id)[0]
        with open(os.path.join(application.UPLOAD_DIR, capture["stored_name"]), "ab") as handle:
            handle.write(b"forged")
        gate.set()
        self.wait_for_jobs()
        capture = get_packet_captures(application.DB_PATH, self.case_id)[0]
        self.assertEqual(capture["analysis_status"], "failed")
        self.assertIn("Integrity check failed", capture["last_error"])
        self.assertEqual(get_network_events(application.DB_PATH, self.case_id), [])
        self.assertIn("Failed", text_of(self.client.get(f"/cases/{self.case_id}")).split("custody-register", 1)[1].split("</table>")[0])

    def test_contamination_is_validated_and_used_by_the_model(self):
        url = f"/api/cases/{self.case_id}/metadata"
        for bad in ("0.30", "0", "abc"):
            self.assertEqual(self.post_json(self.client, self.case_id, url, {"contamination": bad}).status_code, 400)
        self.assertEqual(self.post_json(self.client, self.case_id, url, {"contamination": "0.05"}).status_code, 200)
        self.upload(self.client, self.case_id, "evidence", SAMPLE_CSV, "/cases/{case_id}/upload")
        self.analyze()
        models = [e["details"]["model"] for e in get_events(application.DB_PATH, self.case_id) if e["details"]["model"]]
        self.assertTrue(models)
        self.assertTrue(all(model["contamination"] == 0.05 for model in models))

    def test_disk_image_routes_require_case_ownership(self):
        image_path = os.path.join(self.temp_dir.name, "blank.dd")
        with open(image_path, "wb") as handle:
            handle.write(b"\0" * 4096)
        self.upload(self.client, self.case_id, "images", image_path, "/cases/{case_id}/images/upload")
        with connect(application.DB_PATH) as conn:
            image_id = conn.execute("SELECT id FROM disk_images").fetchone()[0]
        with self.client.get(f"/cases/{self.case_id}/images/{image_id}/download/blank.dd") as download:
            self.assertEqual(download.status_code, 200)
        other = self.signed_in_client("other_user")
        token = self.token(other, "/")
        base = f"/cases/{self.case_id}/images/{image_id}"
        for path in (f"{base}/download/blank.dd", f"{base}/listing/1", f"{base}/manifest", f"{base}/recovered/x.txt"):
            self.assertEqual(other.get(path).status_code, 404, path)
        for path in (f"{base}/analyze", f"{base}/recover"):
            self.assertEqual(other.post(path, data={"csrf_token": token}).status_code, 404, path)
        with connect(application.DB_PATH) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM background_jobs").fetchone()[0], 0)

    @unittest.skipUnless(tsk_available(), "The Sleuth Kit and mtools are required.")
    def test_disk_image_analysis_and_recovery_through_the_job_queue(self):
        image_path = build_partitioned_fat_image(self.temp_dir.name)
        self.upload(self.client, self.case_id, "images", image_path, "/cases/{case_id}/images/upload")
        with connect(application.DB_PATH) as conn:
            image_id = conn.execute("SELECT id FROM disk_images").fetchone()[0]
        token = self.token(self.client, f"/cases/{self.case_id}")
        self.client.post(f"/cases/{self.case_id}/images/{image_id}/analyze", data={"csrf_token": token})
        self.wait_for_jobs()
        self.client.post(f"/cases/{self.case_id}/images/{image_id}/recover", data={"csrf_token": token})
        self.wait_for_jobs()
        page = text_of(self.client.get(f"/cases/{self.case_id}"))
        self.assertIn("Recovery complete:", page)
        self.assertIn("1 marked deleted", page)
        recovered = re.search(r'href="(/cases/\d+/images/[0-9a-f]+/recovered/[^"]+ECRET\.TXT)"', page)
        self.assertIsNotNone(recovered)
        with self.client.get(recovered.group(1)) as download:
            self.assertEqual(download.data, b"confidential exfil plan\n")
        self.assertIn("Verified", page.split("custody-register", 1)[1].split("</table>")[0])
        with self.client.get(f"/cases/{self.case_id}/images/{image_id}/listing/1") as listing:
            self.assertIn(b"KEEP.TXT", listing.data)


class SecurityTests(WorkspaceTestCase):
    def test_next_url_rejects_external_and_backslash_targets(self):
        with application.app.test_request_context("/"):
            for target in ("/\\evil.example", "//evil.example", "https://evil.example/", "javascript:alert(1)", "/ok\r\nx", ""):
                self.assertEqual(application._safe_next_url(target), "/", target)
            self.assertEqual(application._safe_next_url("/cases/3?tab=1"), "/cases/3?tab=1")

    def test_head_requests_never_run_form_handlers(self):
        self.create_account("headuser")
        client = application.app.test_client()
        form = {"username": "headuser", "password": "long-test-password", "role": "user", "email": "x@example.test"}
        for path in ("/login", "/register", "/password/forgot"):
            self.assertEqual(client.open(path, method="HEAD", data=form).status_code, 200, path)
        self.assertEqual(client.get("/").status_code, 302)
        with connect(application.DB_PATH) as conn:
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM login_attempts").fetchone()[0], 0)
            self.assertEqual(conn.execute("SELECT COUNT(*) FROM users").fetchone()[0], 1)

    def test_content_security_policy_allows_only_local_scripts(self):
        policy = application.app.test_client().get("/login").headers["Content-Security-Policy"]
        self.assertIn("script-src 'self';", policy)
        self.assertNotIn("cdn.jsdelivr.net", policy)


class AdministrationTests(WorkspaceTestCase):
    def setUp(self):
        super().setUp()
        self.admin = self.signed_in_client("chief", role="admin", email="chief@example.test")

    def test_audit_page_reports_the_first_broken_record(self):
        case_id = self.new_case(self.admin, "Audit target")
        add_audit(application.DB_PATH, case_id, "NOTE", "one", "chief")
        add_audit(application.DB_PATH, case_id, "NOTE", "two", "chief")
        with connect(application.DB_PATH) as conn:
            target = conn.execute("SELECT id FROM audit WHERE details='one'").fetchone()[0]
            conn.execute("UPDATE audit SET details='edited' WHERE id=?", (target,))
        page = text_of(self.admin.get("/admin/audit-integrity"))
        self.assertIn("Hash chain mismatch detected", page)
        self.assertIn(f"First broken record: audit entry #{target} in case {case_id}", page)
        self.assertIn("was edited", page)
        with connect(application.DB_PATH) as conn:
            conn.execute("UPDATE audit SET details='one' WHERE id=?", (target,))
            conn.execute("DELETE FROM audit WHERE id=?", (target,))
        self.assertIn(f"audit entry #{target + 1}", text_of(self.admin.get("/admin/audit-integrity")))

    def test_operations_page_is_admin_only_and_runs_backups(self):
        user = self.signed_in_client("plain_user")
        self.assertEqual(user.get("/admin/operations").status_code, 403)
        page = text_of(self.admin.get("/admin/operations"))
        for name in ("OpenAI evidence assistant", "VirusTotal threat intelligence", "Password-reset e-mail (SMTP)", "Encrypted backup storage", "The Sleuth Kit"):
            self.assertIn(name, page)
        token = self.token(self.admin, "/admin/operations")
        response = self.admin.post("/admin/operations", data={"csrf_token": token, "action": "backup_now"}, follow_redirects=True)
        self.assertIn("Backup storage is not configured", text_of(response))

        case_id = self.new_case(self.admin, "Anchored case")
        anchor = get_audit_chain_heads(application.DB_PATH)
        manifest = {"audit_anchor": anchor, "created_at": "2026-12-09T00:00:00+00:00"}
        with patch.object(application.backup_evidence, "configured", return_value=True), \
                patch.object(application.backup_evidence, "create_backup", return_value=("a" * 32, 4, anchor)), \
                patch.object(application.backup_evidence, "read_manifest", return_value=manifest):
            self.admin.post("/admin/operations", data={"csrf_token": token, "action": "backup_now"})
            self.wait_for_jobs()
            page = text_of(self.admin.get("/admin/operations"))
            self.assertIn("a" * 32, page)
            self.assertIn("Complete", page)
            verified = self.admin.post("/admin/operations", data={"csrf_token": token, "action": "verify_anchor"}, follow_redirects=True)
            self.assertIn("match the heads anchored", text_of(verified))
            with connect(application.DB_PATH) as conn:
                conn.execute("DELETE FROM audit WHERE case_id=?", (case_id,))
            add_audit(application.DB_PATH, case_id, "CASE_CREATED", "rewritten", "intruder")
            mismatch = self.admin.post("/admin/operations", data={"csrf_token": token, "action": "verify_anchor"}, follow_redirects=True)
            self.assertIn(f"case {case_id}: The anchored record no longer exists", text_of(mismatch))

    def test_backup_scheduler_runs_only_when_the_interval_has_elapsed(self):
        class Stop(Exception):
            pass

        calls = []
        with patch.object(application, "_run_backup", side_effect=lambda *args: calls.append(args)), \
                patch.object(application.time, "sleep", side_effect=Stop):
            with self.assertRaises(Stop):
                application._backup_scheduler(3600)
            self.assertEqual(calls, [("scheduled", "scheduler")])
            run_id = start_backup_run(application.DB_PATH, "manual", "chief")
            self.assertIsNone(start_backup_run(application.DB_PATH, "scheduled", "scheduler"))
            finish_backup_run(application.DB_PATH, run_id, "complete", "b" * 32, 3, 1)
            with self.assertRaises(Stop):
                application._backup_scheduler(3600)
            self.assertEqual(len(calls), 1)

    def test_failed_backup_is_recorded(self):
        token = self.token(self.admin, "/admin/operations")
        with patch.object(application.backup_evidence, "configured", return_value=True), \
                patch.object(application.backup_evidence, "create_backup", side_effect=application.backup_evidence.BackupError("bucket unreachable")):
            self.admin.post("/admin/operations", data={"csrf_token": token, "action": "backup_now"})
            self.wait_for_jobs()
        page = text_of(self.admin.get("/admin/operations"))
        self.assertIn("Failed", page)
        self.assertIn("bucket unreachable", page)


if __name__ == "__main__":
    unittest.main()
