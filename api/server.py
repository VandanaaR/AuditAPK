"""AuditAPK local website. Standard library only.

    python api/server.py            ->  http://127.0.0.1:8000

Binds to 127.0.0.1 so only your own computer can reach it. Uploaded files are deleted as soon as
the scan finishes; reports are kept in memory until the server stops.
"""
import json
import os
import re
import shutil
import sys
import tempfile
import threading
import uuid
from collections import OrderedDict
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "scanner", "src"))
sys.path.insert(0, HERE)

from dscan.report.markdown import render as render_markdown   # noqa: E402
from dscan.scan import ScanError, run_scan                    # noqa: E402
import pages                                                  # noqa: E402

MAX_BYTES = int(os.environ.get("AUDITAPK_MAX_MB", "100")) * 1024 * 1024
MAX_REPORTS = 50
RID = re.compile(r"^[0-9a-f]{32}$")

REPORTS = OrderedDict()          # id -> scan result (in memory only)
LOCK = threading.Lock()
SCAN_LOCK = threading.Semaphore(2)   # at most 2 scans at once on a laptop

CSP_UPLOAD = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
              "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
CSP_REPORT = "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'"


def extract_upload(content_type, body):
    """Return (filename, bytes) of the multipart field named 'file', or raise ValueError."""
    if not content_type or not content_type.lower().startswith("multipart/form-data"):
        raise ValueError("Upload a file using the form on the home page.")
    msg = BytesParser(policy=HTTP).parsebytes(
        b"Content-Type: " + content_type.encode("latin-1", "replace") + b"\r\nMIME-Version: 1.0\r\n\r\n" + body)
    for part in msg.iter_parts():
        if part.get_param("name", header="content-disposition") == "file":
            return part.get_filename() or "", part.get_payload(decode=True) or b""
    raise ValueError("No file was uploaded.")


def scan_bytes(filename, data):
    """Save the upload to a private temp dir, scan it, and always delete it. Returns the result."""
    if not filename.lower().endswith(".apk"):
        raise ScanError("Please upload an .apk file. AAB files are not supported yet.")
    tmp = tempfile.mkdtemp(prefix="auditapk-")
    try:
        path = os.path.join(tmp, uuid.uuid4().hex + ".apk")
        with open(path, "wb") as f:
            f.write(data)
        with SCAN_LOCK:
            return run_scan(path)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)       # the deletion promise, on every path


def store(result):
    rid = uuid.uuid4().hex
    with LOCK:
        REPORTS[rid] = result
        while len(REPORTS) > MAX_REPORTS:
            REPORTS.popitem(last=False)
    return rid


class Handler(BaseHTTPRequestHandler):
    server_version = "AuditAPK"
    sys_version = ""

    def log_message(self, fmt, *args):                # no file names or paths in logs
        sys.stderr.write("%s %s\n" % (self.command, self.path.split("?")[0][:60]))

    def _send(self, status, body, ctype="text/html; charset=utf-8", csp=CSP_REPORT, extra=None):
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            return self._send(200, pages.upload_page(max_mb=MAX_BYTES // 1048576), csp=CSP_UPLOAD)
        if path == "/health":
            return self._send(200, '{"ok": true}', "application/json")
        m = re.match(r"^/report/([0-9a-f]{32})(\.json|\.md)?$", path)
        if m:
            with LOCK:
                result = REPORTS.get(m.group(1))
            if result is None:
                return self._send(404, pages.error_page("That report is no longer available. Scan the APK again."),
                                  csp=CSP_UPLOAD)
            if m.group(2) == ".json":
                return self._send(200, json.dumps(result, indent=2), "application/json",
                                  extra={"Content-Disposition": f'attachment; filename="{m.group(1)[:8]}.json"'})
            if m.group(2) == ".md":
                return self._send(200, render_markdown(result), "text/markdown; charset=utf-8",
                                  extra={"Content-Disposition": f'attachment; filename="{m.group(1)[:8]}.md"'})
            return self._send(200, pages.report_page(m.group(1), result))
        self._send(404, pages.error_page("Page not found."), csp=CSP_UPLOAD)

    def do_POST(self):
        if self.path.split("?")[0] != "/scan":
            return self._send(404, pages.error_page("Page not found."), csp=CSP_UPLOAD)
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            length = 0
        if length <= 0:
            return self._send(400, pages.error_page("No file received."), csp=CSP_UPLOAD)
        if length > MAX_BYTES + 4096:
            return self._send(413, pages.error_page(f"File too large. The limit is {MAX_BYTES // 1048576} MB."),
                              csp=CSP_UPLOAD, extra={"Connection": "close"})
        body = self.rfile.read(length)
        try:
            filename, data = extract_upload(self.headers.get("Content-Type"), body)
            del body
            if len(data) > MAX_BYTES:
                raise ScanError(f"File too large. The limit is {MAX_BYTES // 1048576} MB.")
            result = scan_bytes(filename, data)
        except ValueError as e:
            return self._send(400, pages.error_page(str(e)), csp=CSP_UPLOAD)
        except ScanError as e:
            return self._send(422, pages.error_page(str(e)), csp=CSP_UPLOAD)
        except Exception:
            sys.stderr.write("scan crashed\n")
            return self._send(500, pages.error_page("The scan failed on this file. It may be damaged, "
                                                    "protected, or use a format AuditAPK cannot read yet."),
                              csp=CSP_UPLOAD)
        rid = store(result)
        self._send(303, "", csp=CSP_UPLOAD, extra={"Location": f"/report/{rid}"})


def make_server(host="127.0.0.1", port=8000):
    return ThreadingHTTPServer((host, port), Handler)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    srv = make_server(port=port)
    print(f"AuditAPK is running at http://127.0.0.1:{port}  (Ctrl+C to stop)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
