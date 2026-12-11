"""Exercise a running AI-DFIR deployment end to end over HTTP(S).

    python -m experiments.verify_stack https://localhost:8443 --ca root.crt \
        --evidence <dir from experiments.demo_evidence> [--large-mib 1100]

Administrator credentials are read from AI_DFIR_ADMIN_USERNAME and AI_DFIR_ADMIN_PASSWORD.
"""
import argparse
import hashlib
import http.cookiejar
import json
import os
import re
import ssl
import sys
import time
import urllib.parse
import urllib.request
import uuid


class Session:
    def __init__(self, base_url, ca_file=None):
        self.base_url = base_url.rstrip("/")
        context = ssl.create_default_context(cafile=ca_file) if ca_file else None
        self.jar = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(self.jar),
            urllib.request.HTTPSHandler(context=context),
        )

    def request(self, path, data=None, headers=None, method=None):
        request = urllib.request.Request(self.base_url + path, data=data, headers=headers or {}, method=method)
        with self.opener.open(request, timeout=3600) as response:
            return response.status, dict(response.headers), response.read(), response.url

    def page(self, path):
        return self.request(path)[2].decode("utf-8")

    def token(self, path="/login"):
        return re.search(r'name="csrf-token" content="([^"]+)"', self.page(path)).group(1)

    def form(self, path, fields, token_path):
        body = urllib.parse.urlencode({"csrf_token": self.token(token_path), **fields}).encode()
        return self.request(path, body, {"Content-Type": "application/x-www-form-urlencoded"})

    def upload(self, path, field, file_path, token_path, name=None):
        return self.request(path, *_multipart(self.token(token_path), field, file_path, name))


class _Chain:
    def __init__(self, prefix, path, suffix):
        self.parts = [prefix, path, suffix]
        self.current = None

    def read(self, size=-1):
        while self.parts or self.current:
            if self.current is None:
                part = self.parts.pop(0)
                self.current = open(part, "rb") if isinstance(part, str) else _Bytes(part)
            data = self.current.read(size if size and size > 0 else 1 << 20)
            if data:
                return data
            self.current.close()
            self.current = None
        return b""


class _Bytes:
    def __init__(self, data):
        self.data = data

    def read(self, size):
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    def close(self):
        pass


def _multipart(token, field, path, name=None):
    boundary = uuid.uuid4().hex
    prefix = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"csrf_token\"\r\n\r\n{token}\r\n"
              f"--{boundary}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{name or os.path.basename(path)}\"\r\n"
              "Content-Type: application/octet-stream\r\n\r\n").encode()
    suffix = f"\r\n--{boundary}--\r\n".encode()
    length = len(prefix) + os.path.getsize(path) + len(suffix)
    return _Chain(prefix, path, suffix), {
        "Content-Type": f"multipart/form-data; boundary={boundary}", "Content-Length": str(length),
    }


def flashes(html):
    return [re.sub(r"<[^>]+>", "", item).strip() for item in re.findall(r'<div class="flash [a-z]+">(.*?)</div>', html, re.S)]


def wait_until_idle(session, case_path, timeout=600):
    deadline = time.time() + timeout
    while time.time() < deadline:
        html = session.page(case_path)
        if 'http-equiv="refresh"' not in html:
            return html
        time.sleep(1)
    raise TimeoutError("Background jobs did not finish.")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("base_url")
    parser.add_argument("--ca")
    parser.add_argument("--evidence", required=True)
    parser.add_argument("--large-mib", type=int, default=0)
    args = parser.parse_args()
    results = {}
    session = Session(args.base_url, args.ca)

    status, headers, body, _ = session.request("/healthz")
    results["healthz"] = (status, json.loads(body))
    _, headers, _, _ = session.request("/login")
    results["hsts"] = headers.get("Strict-Transport-Security")
    results["csp_script_src"] = re.search(r"script-src [^;]+", headers.get("Content-Security-Policy", "")).group(0)

    _, headers, _, url = session.form("/login", {
        "username": os.environ["AI_DFIR_ADMIN_USERNAME"], "password": os.environ["AI_DFIR_ADMIN_PASSWORD"], "role": "admin",
    }, "/login")
    cookie = next(c for c in session.jar if c.name == "session")
    results["login"] = {"landing": urllib.parse.urlparse(url).path, "cookie_secure": cookie.secure,
                        "cookie_httponly": cookie.has_nonstandard_attr("HttpOnly")}

    _, _, _, url = session.form("/cases", {"title": "Stack verification case"}, "/")
    case_path = urllib.parse.urlparse(url).path
    evidence = args.evidence
    session.upload(f"{case_path}/upload", "evidence", f"{evidence}/sample_evidence.csv", case_path)
    results["analysis"] = flashes(session.form(f"{case_path}/analyze", {}, case_path)[2].decode())
    for name in ("sample_capture.pcap", "spike_capture.pcap"):
        session.upload(f"{case_path}/pcap/upload", "pcap", f"{evidence}/{name}", case_path)
    session.upload(f"{case_path}/images/upload", "images", f"{evidence}/usb_stick_demo.dd", case_path)
    html = wait_until_idle(session, case_path)
    image_id = re.search(r"/images/([0-9a-f]{32})/analyze", html).group(1)
    session.form(f"{case_path}/images/{image_id}/analyze", {}, case_path)
    wait_until_idle(session, case_path)
    session.form(f"{case_path}/images/{image_id}/recover", {}, case_path)
    html = wait_until_idle(session, case_path)
    results["jobs"] = re.findall(r"<td>(Complete|Failed|Queued|Running|Cancelled)</td>", html)
    results["disk_image"] = re.search(r"Recovery complete:</b>\s*(\d+) files", html).group(1) + " files recovered"
    results["verify"] = flashes(session.form(f"{case_path}/verify", {}, case_path)[2].decode())
    for kind, path in (("pdf", f"{case_path}/report"), ("csv", f"{case_path}/report.csv")):
        status, headers, body, _ = session.request(path)
        results[kind] = {"status": status, "bytes": len(body), "sha256": hashlib.sha256(body).hexdigest()}

    operations = "/admin/operations"
    session.form(operations, {"action": "backup_now"}, operations)
    deadline = time.time() + 600
    while time.time() < deadline:
        html = session.page(operations)
        latest = re.search(r'<tbody>\s*<tr><td>#\d+</td><td>([^<]+)</td><td><span[^>]*>(\w+)</span>.*?<code>([^<]+)</code></td><td>(\d+)</td><td>(\d+)</td>', html, re.S)
        if latest and latest.group(2) != "Running":
            break
        time.sleep(1)
    results["backup"] = {"trigger": latest.group(1), "status": latest.group(2), "backup_id": latest.group(3),
                         "files": int(latest.group(4)), "anchored_cases": int(latest.group(5))}
    results["anchor"] = flashes(session.form(operations, {"action": "verify_anchor"}, operations)[2].decode())

    if args.large_mib:
        large = os.path.join(evidence, "large_blank.raw")
        with open(large, "wb") as handle:
            handle.truncate(args.large_mib * 1024 * 1024)
        started = time.time()
        _, _, body, _ = session.upload(f"{case_path}/images/upload", "images", large, case_path)
        results["large_upload"] = {"mib": args.large_mib, "seconds": round(time.time() - started, 1),
                                   "messages": flashes(body.decode())}
        os.remove(large)
    json.dump(results, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
