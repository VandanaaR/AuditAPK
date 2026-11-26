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


# ---------------- Phase 2 ----------------
import json

from dscan.scan import DATA_DIR

DEBUG = os.path.join(FIX, "app-debug.apk")     # com.codedev.demo: Firebase Auth + Firestore + AdMob


def _kb():
    with open(os.path.join(DATA_DIR, "sdk_kb.json"), encoding="utf-8") as f:
        return json.load(f)


def _taxonomy():
    with open(os.path.join(DATA_DIR, "play_taxonomy.json"), encoding="utf-8") as f:
        return json.load(f)


def test_kb_entries_are_sourced_and_use_real_play_types():
    types = {t for ts in _taxonomy()["categories"].values() for t in ts}
    ids = set()
    for sdk in _kb()["sdks"]:
        assert sdk["id"] not in ids
        ids.add(sdk["id"])
        assert sdk["last_verified"]
        if sdk["status"] == "verified":
            assert sdk["source_url"].startswith("https://"), sdk["id"]
            assert sdk["data"], sdk["id"]
        else:
            assert sdk["data"] == [], "unverified SDKs must not claim data"
        for d in sdk["data"]:
            assert d["play_type"] is None or d["play_type"] in types, (sdk["id"], d["play_type"])
        for p in sdk.get("suggested_purposes", []):
            assert p in _taxonomy()["purposes"], (sdk["id"], p)


@pytest.mark.skipif(not os.path.exists(BUBBLE), reason="bubble.apk fixture missing")
def test_clean_app_draft_claims_nothing_unsupported():
    r = run_scan(BUBBLE)
    assert r["sdks_matched"] == []
    types = {row["type"] for row in r["data_safety"]["detected"]}
    assert types == {"Device or other IDs"} or types == set(), types   # at most the AD_ID-style permission
    assert "Location" not in {row["category"] for row in r["data_safety"]["detected"]}
    assert all(row["level"] == "low" for row in r["data_safety"]["detected"])
    assert "DRAFT" in r["data_safety"]["disclaimer"]


@pytest.mark.skipif(not os.path.exists(DEBUG), reason="app-debug.apk fixture missing")
class TestSampleApp:
    """Ground truth for com.codedev.demo, read from its manifest and package list."""

    @pytest.fixture(scope="class")
    def r(self):
        return run_scan(DEBUG)

    def test_sdks_found(self, r):
        ids = {m["id"] for m in r["sdks_matched"]}
        assert {"firebase_auth", "firebase_firestore", "google_mobile_ads", "google_ump"} <= ids

    def test_no_false_sdks(self, r):
        ids = {m["id"] for m in r["sdks_matched"]}
        # firebase.database.collection belongs to Firestore; gms.measurement comes with AdMob.
        for bad in ("firebase_realtime_database", "firebase_analytics", "firebase_crashlytics",
                    "firebase_messaging", "firebase_remote_config"):
            assert bad not in ids, bad
        assert "firebase_analytics" in {p["id"] for p in r["sdks_possible"]}

    def test_unverified_sdk_makes_no_claims(self, r):
        assert any(n["sdk"].startswith("Google User Messaging") for n in r["data_safety"]["needs_review"])
        for row in r["data_safety"]["detected"]:
            assert "Google User Messaging Platform (consent SDK)" not in row["sdks"]

    def test_expected_data_types(self, r):
        rows = {row["type"]: row for row in r["data_safety"]["detected"]}
        assert rows["Device or other IDs"]["level"] == "high"
        assert rows["App interactions"]["level"] == "high"
        assert rows["Email address"]["level"] == "medium"       # depends on usage
        assert "Precise location" not in rows and "Contacts" not in rows

    def test_risks(self, r):
        rules = {x["rule"] for x in r["risks"]}
        assert {"debuggable", "ads_sdk", "unverified_sdk"} <= rules
