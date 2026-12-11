import json
import os
import re
import socketserver
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from werkzeug.security import generate_password_hash

import app as application
from database import create_user, init_db

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SAMPLE_CSV = os.path.join(ROOT, "sample_evidence.csv")


class WorkspaceTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.saved = {
            name: getattr(application, name)
            for name in ("DB_PATH", "UPLOAD_DIR", "REPORT_DIR", "IMAGE_ARTIFACT_DIR")
        }
        application.DB_PATH = os.path.join(self.temp_dir.name, "test.sqlite3")
        application.UPLOAD_DIR = os.path.join(self.temp_dir.name, "uploads")
        application.REPORT_DIR = os.path.join(self.temp_dir.name, "reports")
        application.IMAGE_ARTIFACT_DIR = os.path.join(application.REPORT_DIR, "image_analysis")
        for path in (application.UPLOAD_DIR, application.IMAGE_ARTIFACT_DIR):
            os.makedirs(path)
        init_db(application.DB_PATH)
        application.app.config.update(TESTING=True)

    def tearDown(self):
        self.wait_for_jobs()
        for name, value in self.saved.items():
            setattr(application, name, value)
        self.temp_dir.cleanup()

    @staticmethod
    def wait_for_jobs():
        application.IMAGE_WORKER.submit(lambda: None).result(timeout=120)
        application.BACKUP_WORKER.submit(lambda: None).result(timeout=120)

    def create_account(self, username, password="long-test-password", role="user", email=""):
        return create_user(application.DB_PATH, username, generate_password_hash(password), role, email)

    def token(self, client, path="/login"):
        response = client.get(path)
        match = re.search(rb'name="csrf-token" content="([^"]+)"', response.data)
        self.assertIsNotNone(match, response.data[:300])
        return match.group(1).decode()

    def signed_in_client(self, username, role="user", password="long-test-password", email=""):
        self.create_account(username, password, role, email)
        client = application.app.test_client()
        response = client.post("/login", data={
            "csrf_token": self.token(client), "username": username,
            "password": password, "role": role,
        })
        self.assertEqual(response.status_code, 302)
        return client

    def new_case(self, client, title="Test case"):
        response = client.post("/cases", data={"csrf_token": self.token(client, "/"), "title": title})
        self.assertEqual(response.status_code, 302)
        return int(response.headers["Location"].rstrip("/").split("/")[-1])

    def upload(self, client, case_id, field, path, url, name=None):
        with open(path, "rb") as handle:
            return client.post(url.format(case_id=case_id), data={
                "csrf_token": self.token(client, f"/cases/{case_id}"),
                field: (handle, name or os.path.basename(path)),
            }, content_type="multipart/form-data")

    def post_json(self, client, case_id, path, payload):
        return client.post(path, json=payload, headers={"X-CSRFToken": self.token(client, f"/cases/{case_id}")})


class _SMTPHandler(socketserver.StreamRequestHandler):
    def handle(self):
        self.wfile.write(b"220 localhost ESMTP test server\r\n")
        data_mode, lines = False, []
        while True:
            line = self.rfile.readline()
            if not line:
                return
            if data_mode:
                if line in (b".\r\n", b".\n"):
                    self.server.messages.append(b"".join(lines))
                    lines, data_mode = [], False
                    self.wfile.write(b"250 OK\r\n")
                else:
                    lines.append(line[1:] if line.startswith(b"..") else line)
                continue
            command = line[:4].upper()
            if command == b"EHLO":
                self.wfile.write(b"250-localhost\r\n250 HELP\r\n")
            elif command == b"DATA":
                data_mode = True
                self.wfile.write(b"354 End data with <CR><LF>.<CR><LF>\r\n")
            elif command == b"QUIT":
                self.wfile.write(b"221 Bye\r\n")
                return
            else:
                self.wfile.write(b"250 OK\r\n")


class LocalSMTPServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self):
        super().__init__(("127.0.0.1", 0), _SMTPHandler)
        self.messages = []

    def __enter__(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()


class LocalJSONServer(ThreadingHTTPServer):
    """Records requests and answers each with responder(path, headers, body) -> (status, dict)."""

    daemon_threads = True

    def __init__(self, responder):
        self.requests = []
        self.responder = responder
        server = self

        class Handler(BaseHTTPRequestHandler):
            def _answer(self):
                length = int(self.headers.get("Content-Length") or 0)
                body = self.rfile.read(length) if length else b""
                server.requests.append({"method": self.command, "path": self.path,
                                        "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                status, payload = server.responder(self.path, self.headers, body)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            do_GET = do_POST = _answer

            def log_message(self, *_args):
                pass

        super().__init__(("127.0.0.1", 0), Handler)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_address[1]}"

    def __enter__(self):
        threading.Thread(target=self.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *exc):
        self.shutdown()
        self.server_close()
