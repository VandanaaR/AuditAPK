"""Tests for the local website. Run from the repo root:  python -m pytest api/tests -q"""
import glob
import http.client
import json
import os
import sys
import tempfile
import threading
import uuid

import pytest

API = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
sys.path.insert(0, API)

import pages    # noqa: E402
import server   # noqa: E402

FIX = os.path.join(API, "..", "scanner", "tests", "fixtures")
DEBUG = os.path.join(FIX, "app-debug.apk")
BUBBLE = os.path.join(FIX, "bubble.apk")


@pytest.fixture(scope="module")
def srv():
    s = server.make_server(port=0)
    t = threading.Thread(target=s.serve_forever, daemon=True)
    t.start()
    yield s.server_address[1]
    s.shutdown()


def request(port, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    out = (r.status, dict(r.getheaders()), data)
    c.close()
    return out


def multipart(filename, data, field="file"):
    b = uuid.uuid4().hex
    body = (f"--{b}\r\nContent-Disposition: form-data; name=\"{field}\"; filename=\"{filename}\"\r\n"
            f"Content-Type: application/octet-stream\r\n\r\n").encode() + data + f"\r\n--{b}--\r\n".encode()
    return body, {"Content-Type": f"multipart/form-data; boundary={b}"}


def leftover_temp_dirs():
    return set(glob.glob(os.path.join(tempfile.gettempdir(), "auditapk-*")))


def test_home_page(srv):
    status, h, body = request(srv, "GET", "/")
    assert status == 200 and b"<form" in body and b"Scan APK" in body
    assert "frame-ancestors 'none'" in h["Content-Security-Policy"]


def test_unknown_routes_and_bad_report_ids(srv):
    assert request(srv, "GET", "/nope")[0] == 404
    assert request(srv, "GET", "/report/" + "0" * 32)[0] == 404
    assert request(srv, "GET", "/report/../../etc/passwd")[0] == 404
    assert request(srv, "GET", "/report/abc")[0] == 404


def test_rejects_wrong_extension_and_leaves_no_files(srv):
    before = leftover_temp_dirs()
    body, hdr = multipart("evil.exe", b"MZ....")
    status, _, page = request(srv, "POST", "/scan", body, hdr)
    assert status == 422 and b"Please upload an .apk" in page
    assert leftover_temp_dirs() == before


def test_rejects_garbage_apk_and_leaves_no_files(srv):
    before = leftover_temp_dirs()
    body, hdr = multipart("fake.apk", b"this is not a zip")
    status, _, page = request(srv, "POST", "/scan", body, hdr)
    assert status == 422 and b"not a valid APK" in page
    assert leftover_temp_dirs() == before


def test_rejects_non_multipart_and_missing_file(srv):
    assert request(srv, "POST", "/scan", b"x=1", {"Content-Type": "application/x-www-form-urlencoded"})[0] == 400
    body, hdr = multipart("a.apk", b"data", field="other")
    assert request(srv, "POST", "/scan", body, hdr)[0] == 400


def test_size_limit(srv, monkeypatch):
    monkeypatch.setattr(server, "MAX_BYTES", 1000)
    body, hdr = multipart("big.apk", b"A" * 20000)
    assert request(srv, "POST", "/scan", body, hdr)[0] == 413


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_full_flow_on_sample_app(srv):
    before = leftover_temp_dirs()
    with open(DEBUG, "rb") as f:
        body, hdr = multipart("app-debug.apk", f.read())
    status, h, _ = request(srv, "POST", "/scan", body, hdr)
    assert status == 303 and h["Location"].startswith("/report/")
    loc = h["Location"]
    assert leftover_temp_dirs() == before                      # upload deleted

    status, h, page = request(srv, "GET", loc)
    text = page.decode()
    assert status == 200
    assert "com.codedev.demo" in text and "Firebase Authentication" in text
    assert "Google Mobile Ads SDK (AdMob)" in text and "Not verified" in text
    assert "DRAFT for human review" in text and "debug build" in text
    assert "<script" not in text                               # report page runs no script
    assert "script-src" not in h["Content-Security-Policy"]

    rid = loc.rsplit("/", 1)[1]
    st, hh, js = request(srv, "GET", f"/report/{rid}.json")
    assert st == 200 and json.loads(js)["package"] == "com.codedev.demo"
    assert "attachment" in hh["Content-Disposition"]
    st, _, md = request(srv, "GET", f"/report/{rid}.md")
    assert st == 200 and b"DRAFT for human review" in md


@pytest.mark.skipif(not os.path.exists(BUBBLE), reason="bubble.apk fixture missing")
def test_clean_app_page_shows_nothing_detected(srv):
    with open(BUBBLE, "rb") as f:
        body, hdr = multipart("bubble.apk", f.read())
    _, h, _ = request(srv, "POST", "/scan", body, hdr)
    _, _, page = request(srv, "GET", h["Location"])
    text = page.decode()
    assert "org.codeberg.scovillo.bubble" in text and "Nothing detected" in text
    assert "None recognised from AuditAPK" in text


def test_untrusted_apk_text_is_escaped():
    """APK strings are attacker-controlled. None may reach the page as live HTML."""
    evil = "<script>alert(1)</script><img src=x onerror=alert(2)>"
    r = {
        "package": evil, "version_name": evil, "version_code": "1", "min_sdk": evil, "target_sdk": evil,
        "permissions": [evil], "components": {},
        "dex": {"library_prefixes": [{"prefix": evil, "classes": 1}],
                "sensitive_calls": [{"rule": evil, "data_type": evil, "called_by": evil, "confidence": evil}]},
        "network": {"urls_found": [evil], "uses_cleartext_traffic": None, "debuggable": None, "allow_backup": None},
        "minified": {"is_minified": True, "obfuscated_packages": 1, "total_packages": 1, "ratio": 1.0},
        "other_libraries": [{"root": evil, "packages": 1}],
        "sdks_matched": [{"id": "x", "name": evil, "status": "verified", "matched_packages": [evil],
                          "entry": {"source_url": "https://example.com/'><script>1</script>", "last_verified": evil}}],
        "sdks_possible": [{"id": "y", "name": evil, "matched_packages": [evil], "reason": evil}],
        "risks": [{"level": "high", "rule": "r", "text": evil}],
        "data_safety": {"disclaimer": evil, "purposes_note": evil, "encryption_in_transit": evil,
                        "not_detected": [evil], "not_detected_note": evil,
                        "needs_your_decision": [{"sdk": evil, "detail": evil, "condition": evil}],
                        "needs_review": [{"sdk": evil, "text": evil}],
                        "detected": [{"category": evil, "type": evil, "level": "high", "status": evil,
                                      "suggested_purposes": [evil],
                                      "evidence": [{"source": evil, "condition": evil}]}]},
    }
    html = pages.report_page("a" * 32, r)
    assert "<script" not in html.lower()
    assert "<img" not in html.lower()
    assert "&lt;script&gt;" in html


# ---- Phase 3: summary, comparison box, shareable page -------------------------------------------

def multipart_form(filename, data, declared=None):
    b = uuid.uuid4().hex
    parts = [f"--{b}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{filename}\"\r\n"
             f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n"]
    if declared is not None:
        parts.append(f"--{b}\r\nContent-Disposition: form-data; name=\"declared\"\r\n\r\n".encode()
                     + declared.encode() + b"\r\n")
    parts.append(f"--{b}--\r\n".encode())
    return b"".join(parts), {"Content-Type": f"multipart/form-data; boundary={b}"}


def test_home_page_has_declaration_box(srv):
    _, _, body = request(srv, "GET", "/")
    assert b"name=declared" in body and b"compare with what you declared" in body


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_comparison_summary_and_shareable_page(srv):
    declared = "No data collected\nNo data shared with third parties\n<script>alert(1)</script>"
    body, hdr = multipart_form("app-debug.apk", open(DEBUG, "rb").read(), declared)
    status, h, _ = request(srv, "POST", "/scan", body, hdr)
    assert status == 303
    rid = h["Location"].rsplit("/", 1)[1]
    status, _, page = request(srv, "GET", f"/report/{rid}")
    text = page.decode()
    assert status == 200 and "<h2>Summary</h2>" in text
    assert "Compared with your Play declaration" in text and "no data is collected or shared" in text
    assert "<script>alert(1)" not in text                       # pasted text is never echoed
    status, h, shared = request(srv, "GET", f"/report/{rid}.html")
    s = shared.decode()
    assert status == 200 and "attachment" in h["Content-Disposition"]
    assert "Download JSON" not in s and "Scan another APK" not in s and "<script" not in s
    assert "Compared with your Play declaration" in s
    status, _, md = request(srv, "GET", f"/report/{rid}.md")
    assert b"Compared with your Play declaration" in md


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_unreadable_declaration_and_no_declaration(srv):
    body, hdr = multipart_form("app-debug.apk", open(DEBUG, "rb").read(), "just some random words")
    _, h, _ = request(srv, "POST", "/scan", body, hdr)
    _, _, page = request(srv, "GET", h["Location"])
    assert b"could not read any" in page
    body, hdr = multipart_form("app-debug.apk", open(DEBUG, "rb").read())
    _, h, _ = request(srv, "POST", "/scan", body, hdr)
    _, _, page = request(srv, "GET", h["Location"])
    assert b"Compared with your Play declaration" not in page and b"<h2>Summary</h2>" in page


def _bundle(entries):
    import io, zipfile
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        for name, data in entries.items():
            z.writestr(name, data)
    return buf.getvalue()


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_xapk_scans_base_apk_and_ignores_splits(srv):
    before = leftover_temp_dirs()
    apk = open(DEBUG, "rb").read()
    xapk = _bundle({"manifest.json": json.dumps({"package_name": "com.codedev.demo"}),
                    "config.en.apk": b"not an apk", "com.codedev.demo.apk": apk})
    body, hdr = multipart("demo.xapk", xapk)
    status, h, _ = request(srv, "POST", "/scan", body, hdr)
    assert status == 303
    st, _, js = request(srv, "GET", h["Location"] + ".json")
    assert json.loads(js)["package"] == "com.codedev.demo"
    assert leftover_temp_dirs() == before


def test_bad_bundles_are_rejected_cleanly(srv):
    before = leftover_temp_dirs()
    for name, data in (("a.xapk", b"not a zip"), ("b.xapk", _bundle({"readme.txt": b"hi"}))):
        body, hdr = multipart(name, data)
        status, _, page = request(srv, "POST", "/scan", body, hdr)
        assert status == 422
    assert leftover_temp_dirs() == before


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_aab_is_accepted_and_scanned(srv):
    import io, sys, zipfile
    sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "scanner", "tests"))
    from test_aab import manifest_bytes
    buf = io.BytesIO()
    with zipfile.ZipFile(DEBUG) as apk, zipfile.ZipFile(buf, "w") as aab:
        aab.writestr("base/manifest/AndroidManifest.xml", manifest_bytes())
        for n in apk.namelist():
            if n.endswith(".dex"):
                aab.writestr("base/dex/" + os.path.basename(n), apk.read(n))
    before = leftover_temp_dirs()
    body, hdr = multipart("app.aab", buf.getvalue())
    status, h, _ = request(srv, "POST", "/scan", body, hdr)
    assert status == 303
    st, _, js = request(srv, "GET", h["Location"] + ".json")
    assert json.loads(js)["package"] == "com.example.bundle"
    assert leftover_temp_dirs() == before
