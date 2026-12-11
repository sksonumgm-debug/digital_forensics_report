import base64
import io
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

import backup_evidence
from database import add_audit, connect, create_case, get_audit_chain_heads, init_db, verify_audit_anchor


class MemoryS3:
    def __init__(self):
        self.objects = {}

    def head_bucket(self, **_kwargs):
        return {}

    def create_bucket(self, **_kwargs):
        return {}

    def upload_fileobj(self, fileobj, bucket, key, Config=None):
        chunks = []
        while True:
            chunk = fileobj.read(7)
            if not chunk:
                break
            chunks.append(chunk)
        self.objects[(bucket, key)] = b"".join(chunks)

    def put_object(self, Bucket, Key, Body, **_kwargs):
        self.objects[(Bucket, Key)] = Body
        return {}

    def get_object(self, Bucket, Key, **_kwargs):
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def list_objects_v2(self, Bucket, Prefix, Delimiter, **_kwargs):
        prefixes = {
            "/".join(key.split("/")[:2]) + "/"
            for stored_bucket, key in self.objects
            if stored_bucket == Bucket and key.startswith(Prefix)
        }
        return {"CommonPrefixes": [{"Prefix": prefix} for prefix in sorted(prefixes)]}


class EncryptedBackupTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.root = Path(self.temp_dir.name) / "source"
        self.root.mkdir()
        (self.root / "uploads").mkdir()
        (self.root / "reports").mkdir()
        (self.root / "uploads" / "evidence.csv").write_bytes(b"authorized test evidence\n" * 50000)
        (self.root / "reports" / "case.pdf").write_bytes(b"report fixture\n")
        self.database = str(self.root / "ai_dfir.sqlite3")
        init_db(self.database)
        self.case_id = create_case(self.database, "backup test", "", None)
        add_audit(self.database, self.case_id, "CASE_CREATED", "created", "tester")
        add_audit(self.database, self.case_id, "NOTE", "second", "tester")
        self.s3 = MemoryS3()
        self.environment = patch.dict(
            os.environ,
            {
                "AI_DFIR_S3_BUCKET": "test-bucket",
                "AI_DFIR_S3_ACCESS_KEY": "test-access-key",
                "AI_DFIR_S3_SECRET_KEY": "test-secret-key",
                "AI_DFIR_BACKUP_ENCRYPTION_KEY": base64.b64encode(b"e" * 32).decode(),
                "AI_DFIR_BACKUP_SIGNING_KEY": "signing-key-with-at-least-32-bytes",
            },
        )
        self.environment.start()
        self.client_patch = patch.object(backup_evidence, "_client", return_value=self.s3)
        self.client_patch.start()

    def tearDown(self):
        self.client_patch.stop()
        self.environment.stop()
        self.temp_dir.cleanup()

    def test_backup_encrypts_objects_and_restores_verified_files(self):
        backup_id, count, anchor = backup_evidence.create_backup(self.root)
        self.assertEqual(count, 3)
        self.assertEqual(anchor[str(self.case_id)]["entries"], 2)
        for stored in self.s3.objects.values():
            self.assertNotIn(b"authorized test evidence", stored)
            self.assertNotIn(b"report fixture", stored)
            self.assertNotIn(b"evidence.csv", stored)
        self.assertIn(backup_id, backup_evidence.list_backups())
        manifest = backup_evidence.read_manifest(backup_id)
        self.assertEqual(manifest["audit_anchor"], anchor)
        destination = Path(self.temp_dir.name) / "restored"
        self.assertEqual(backup_evidence.restore_backup(backup_id, destination), 3)
        self.assertEqual(
            (destination / "uploads" / "evidence.csv").read_bytes(),
            b"authorized test evidence\n" * 50000,
        )
        with closing(sqlite3.connect(destination / "ai_dfir.sqlite3")) as conn:
            self.assertEqual(conn.execute("SELECT title FROM cases").fetchone()[0], "backup test")

    def test_restore_rejects_tampered_objects_without_leaving_partial_output(self):
        backup_id, _, _ = backup_evidence.create_backup(self.root)
        data_key = next(
            key for bucket, key in self.s3.objects
            if bucket == "test-bucket" and key.endswith("/data/00000001")
        )
        stored = bytearray(self.s3.objects[("test-bucket", data_key)])
        stored[20] ^= 1
        self.s3.objects[("test-bucket", data_key)] = bytes(stored)
        destination = Path(self.temp_dir.name) / "bad-restore"
        with self.assertRaises(backup_evidence.BackupError):
            backup_evidence.restore_backup(backup_id, destination)
        self.assertFalse(destination.exists())

    def test_swapped_object_and_wrong_key_are_rejected(self):
        backup_id, _, _ = backup_evidence.create_backup(self.root)
        first = ("test-bucket", f"ai-dfir/{backup_id}/data/00000000")
        second = ("test-bucket", f"ai-dfir/{backup_id}/data/00000001")
        self.s3.objects[first], self.s3.objects[second] = self.s3.objects[second], self.s3.objects[first]
        with self.assertRaises(backup_evidence.BackupError):
            backup_evidence.restore_backup(backup_id, Path(self.temp_dir.name) / "swapped")
        with patch.dict(os.environ, {"AI_DFIR_BACKUP_ENCRYPTION_KEY": base64.b64encode(b"f" * 32).decode()}):
            with self.assertRaises(backup_evidence.BackupError):
                backup_evidence.read_manifest(backup_id)

    def test_anchor_detects_a_consistently_rewritten_audit_chain(self):
        _, _, anchor = backup_evidence.create_backup(self.root)
        self.assertEqual(verify_audit_anchor(self.database, anchor), [])
        add_audit(self.database, self.case_id, "LATER", "after backup", "tester")
        self.assertEqual(verify_audit_anchor(self.database, anchor), [])
        with connect(self.database) as conn:
            conn.execute("DELETE FROM audit WHERE case_id=?", (self.case_id,))
        add_audit(self.database, self.case_id, "CASE_CREATED", "rewritten", "intruder")
        add_audit(self.database, self.case_id, "NOTE", "rewritten", "intruder")
        mismatches = verify_audit_anchor(self.database, anchor)
        self.assertEqual([item["case_id"] for item in mismatches], [self.case_id])
        self.assertEqual(len(get_audit_chain_heads(self.database)), 1)

    def test_missing_configuration_is_reported(self):
        with patch.dict(os.environ, {"AI_DFIR_BACKUP_ENCRYPTION_KEY": "", "AI_DFIR_S3_SSE_KEY": ""}):
            self.assertFalse(backup_evidence.configured())
            with self.assertRaises(backup_evidence.BackupError):
                backup_evidence.create_backup(self.root)


if __name__ == "__main__":
    unittest.main()
