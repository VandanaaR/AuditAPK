"""Tests. Put APKs in tests/fixtures/ (gitignored). Tests skip if a fixture is missing."""
import io
import os
import zipfile

import pytest

from dscan.scan import ScanError, run_scan

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
BUBBLE = os.path.join(FIX, "bubble.apk")        # org.codeberg.scovillo.bubble 1.4


def test_rejects_non_zip(tmp_path):
    p = tmp_path / "x.apk"
    p.write_bytes(b"not an apk")
    with pytest.raises(ScanError):
        run_scan(str(p))


def test_rejects_zip_without_manifest(tmp_path):
    p = tmp_path / "x.apk"
    with zipfile.ZipFile(p, "w") as z:
        z.writestr("hello.txt", "hi")
    with pytest.raises(ScanError):
        run_scan(str(p))


def test_rejects_aab(tmp_path):
    p = tmp_path / "x.aab"
    p.write_bytes(b"x")
    with pytest.raises(ScanError):
        run_scan(str(p))


@pytest.mark.skipif(not os.path.exists(BUBBLE), reason="bubble.apk fixture missing")
class TestBubble:
    """Ground truth from reading the app by hand: clean app, 2 permissions, no tracker SDKs."""

    @pytest.fixture(scope="class")
    def r(self):
        return run_scan(BUBBLE)

    def test_identity(self, r):
        assert r["package"] == "org.codeberg.scovillo.bubble"
        assert r["version_name"] == "1.4"

    def test_permissions(self, r):
        assert r["permissions"] == ["android.permission.INTERNET", "android.permission.VIBRATE"]

    def test_no_trackers(self, r):
        prefixes = [p["prefix"] for p in r["dex"]["library_prefixes"]]
        for bad in ("com.google.firebase", "com.facebook", "com.appsflyer", "com.adjust", "io.sentry"):
            assert not any(p.startswith(bad) for p in prefixes)

    def test_no_app_or_sdk_sensitive_calls(self, r):
        # Only androidx support-library code mentions these APIs; the app and SDKs never call them.
        for hit in r["dex"]["sensitive_calls"]:
            assert hit["called_by"] == "framework library only", hit
            assert hit["confidence"] == "low"

    def test_finds_own_and_libraries(self, r):
        prefixes = [p["prefix"] for p in r["dex"]["library_prefixes"]]
        assert any(p.startswith("dev.whyoleg.cryptography") for p in prefixes)
        assert not any(p.startswith("org.codeberg.scovillo") for p in prefixes)


@pytest.mark.skipif(not os.path.exists(BUBBLE), reason="bubble.apk fixture missing")
def test_walker_finds_real_app_call():
    """Positive control: a game UI app must call TextView / GL10, and the walker must say so."""
    from dscan.dex import Dex
    z = zipfile.ZipFile(BUBBLE)
    dex = Dex(z.read("classes.dex"))
    refs = list(dex.method_refs())
    wanted = {i for i, (c, m) in enumerate(refs)
              if c in ("Landroid/widget/TextView;", "Ljavax/microedition/khronos/opengles/GL10;")}
    assert wanted
    callers = {c for cs in dex.callers_of(wanted).values() for c in cs}
    assert any(c.startswith("Lorg/codeberg/scovillo/") for c in callers), callers
