"""App Bundle (.aab) support, tested on a synthetic bundle built from the sample debug APK."""
import os
import zipfile

import pytest

from dscan.axml import parse_manifest_proto
from dscan.scan import ScanError, run_scan

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
DEBUG = os.path.join(FIX, "app-debug.apk")


def _v(n):
    out = b""
    while True:
        b = n & 0x7F
        n >>= 7
        out += bytes([b | (0x80 if n else 0)])
        if not n:
            return out


def _ld(num, payload):
    return _v(num << 3 | 2) + _v(len(payload)) + payload


def _attr(name, value):
    return _ld(4, _ld(2, name.encode()) + _ld(3, value.encode()))


def _element(name, attrs=(), children=()):
    body = _ld(3, name.encode()) + b"".join(_attr(k, v) for k, v in attrs)
    body += b"".join(_ld(5, c) for c in children)
    return _ld(1, body)                                  # XmlNode{element = 1}


def manifest_bytes():
    return _element("manifest", [("package", "com.example.bundle"), ("versionName", "2.5"), ("versionCode", "7")], [
        _element("uses-sdk", [("minSdkVersion", "26"), ("targetSdkVersion", "35")]),
        _element("uses-permission", [("name", "android.permission.CAMERA")]),
        _element("uses-permission", [("name", "android.permission.READ_SMS")]),
        _element("application", [("allowBackup", "true")], [
            _element("activity", [("name", ".MainActivity")]),
            _element("service", [("name", "com.example.bundle.VpnSvc"),
                                 ("permission", "android.permission.BIND_VPN_SERVICE")])])])


def test_proto_manifest_parser():
    els = parse_manifest_proto(manifest_bytes())
    tags = [t for t, _ in els]
    assert tags[0] == "manifest" and "uses-permission" in tags and "service" in tags
    assert els[0][1]["package"] == "com.example.bundle"


def test_proto_manifest_rejects_garbage_and_deep_nesting():
    with pytest.raises(ValueError):
        parse_manifest_proto(b"\x0a\xff\xff\xff\xff\x0f")          # length runs past the data
    deep = _element("manifest")
    for _ in range(200):
        deep = _element("a", children=[deep])
    with pytest.raises(ValueError):
        parse_manifest_proto(deep)


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
def test_scan_a_bundle_end_to_end(tmp_path):
    p = tmp_path / "app.aab"
    with zipfile.ZipFile(DEBUG) as apk, zipfile.ZipFile(p, "w") as aab:
        aab.writestr("base/manifest/AndroidManifest.xml", manifest_bytes())
        aab.writestr("BundleConfig.pb", b"")
        for n in apk.namelist():
            if n.endswith(".dex"):
                aab.writestr(f"base/dex/{os.path.basename(n)}", apk.read(n))
        aab.writestr("base/lib/arm64-v8a/libfoo.so", b"\x7fELF")
    r = run_scan(str(p))
    assert r["format"] == "aab" and r["package"] == "com.example.bundle" and r["version_name"] == "2.5"
    assert r["target_sdk"] == "35" and "android.permission.CAMERA" in r["permissions"]
    assert "com.example.bundle.MainActivity" in r["components"]["activity"]     # relative name resolved
    assert r["native_libs"] == ["libfoo.so"] and r["native_abis"] == ["arm64-v8a"]
    assert r["dex"]["class_count"] > 1000                                         # the dex files were read
    rules = {x["rule"] for x in r["risks"]}
    assert {"sms_call_log", "vpn_service", "native_code"} <= rules
    assert any(s["id"] == "firebase_auth" for s in r["sdks_matched"])


def test_bundle_without_manifest_is_rejected(tmp_path):
    p = tmp_path / "x.aab"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("base/dex/classes.dex", b"dex\n035\0")
    with pytest.raises(ScanError):
        run_scan(str(p))


def test_cli_missing_file_gives_a_clear_message(capsys):
    from dscan.cli import main
    assert main(["no/such/file.aab"]) == 2
    assert "file not found" in capsys.readouterr().err
