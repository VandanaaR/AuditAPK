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


def test_rejects_a_non_zip_aab(tmp_path):
    p = tmp_path / "x.aab"
    p.write_bytes(b"x")
    with pytest.raises(ScanError):
        run_scan(str(p))


@pytest.mark.skipif(not os.path.exists(BUBBLE), reason="bubble.apk fixture missing")
class TestBubble:
    """Ground truth from reading the app by hand: clean app, 2 permissions, no tracker SDKs."""

    @pytest.fixture(scope="class")
    @classmethod
    def r(cls):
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
    @classmethod
    def r(cls):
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


# ---------------- Round 3: lessons from webgpt, geminiassist, pennywise ----------------
from dscan.analyze import analyze, is_obfuscated

WEBGPT = os.path.join(FIX, "webgpt.apk")          # org.webgpt.app 6.30 (WebView wrapper, minified)
GEMINI = os.path.join(FIX, "geminiassist.apk")    # io.github.acidefluorhydrique.geminiassist 1.5


def test_every_api_rule_maps_to_a_real_play_type():
    """Regression: 9 rules used category names ('Location') and their hits were silently dropped."""
    types = {t for ts in _taxonomy()["categories"].values() for t in ts}
    with open(os.path.join(DATA_DIR, "api_map.json"), encoding="utf-8") as f:
        rules = json.load(f)
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for r in rules:
        assert r["play_type"] is None or r["play_type"] in types, r["id"]
        alt = r.get("play_type_if_missing")
        assert alt is None or alt["play_type"] in types, r["id"]


@pytest.mark.parametrize("name,expected", [
    ("i.z", True), ("ic7", True), ("m4b", True), ("a0.b", True), ("m28$a", True), ("io", True),
    ("com.google.firebase.auth", False), ("okhttp3.internal", False), ("androidx.core.app", False),
    ("io.ktor.client", False), ("dev.whyoleg.cryptography", False), ("coil3.target", False),
    ("org.webgpt.app", False), ("kotlinx.coroutines", False)])
def test_is_obfuscated(name, expected):
    assert is_obfuscated(name) is expected


def _synthetic(perms, caller, rule="location_manager"):
    """A minimal raw result: one sensitive API hit from `caller`, nothing else."""
    return {
        "package": "com.example.app", "version_name": "1", "version_code": "1", "min_sdk": "21",
        "target_sdk": "34", "permissions": perms, "components": {},
        "dex": {"class_count": 1, "package_count": 1, "packages": ["com.example.app"],
                "library_prefixes": [], "urls": [],
                "sensitive_calls": [{"rule": rule, "methods": ["x"], "app_callers": [], "library_callers": [caller]}]},
        "network": {"urls_found": [], "uses_cleartext_traffic": None, "debuggable": None, "allow_backup": None},
        "native_abis": [], "native_libs": []}


def _types(r):
    return {row["type"]: row["level"] for row in r["data_safety"]["detected"]}


def test_location_call_reaches_the_draft_with_the_right_type():
    r = analyze(_synthetic(["android.permission.ACCESS_FINE_LOCATION"], "com.vendor.locsdk.Tracker"))
    assert _types(r).get("Precise location") == "high"
    r = analyze(_synthetic(["android.permission.ACCESS_COARSE_LOCATION"], "com.vendor.locsdk.Tracker"))
    assert _types(r).get("Approximate location") == "high"


def test_call_without_the_required_permission_is_not_counted():
    r = analyze(_synthetic([], "com.vendor.locsdk.Tracker"))
    assert "Precise location" not in _types(r) and "Approximate location" not in _types(r)
    assert r["dex"]["sensitive_calls"][0]["blocked_by_missing_permission"] is True


def test_obfuscated_caller_goes_to_review_not_to_the_draft():
    r = analyze(_synthetic(["android.permission.ACCESS_FINE_LOCATION"], "k40"))
    assert _types(r).get("Precise location") == "low"        # only the permission row; the call did not raise it
    assert any("k40" in n["text"] for n in r["data_safety"]["needs_review"])


def test_no_play_type_means_needs_your_decision_not_dropped():
    r = analyze(_synthetic([], "com.vendor.clip.Reader", rule="clipboard_read"))
    assert any("clipboard_read" in u["sdk"] for u in r["data_safety"]["needs_your_decision"])


@pytest.mark.skipif(not (os.path.exists(WEBGPT) and os.path.exists(GEMINI)), reason="webgpt/gemini fixtures missing")
class TestWebViewApps:
    @pytest.fixture(scope="class")
    def both(self):
        return run_scan(WEBGPT), run_scan(GEMINI)

    def test_minified_is_flagged(self, both):
        for r in both:
            assert r["minified"]["is_minified"] is True
            assert "minified" in {x["rule"] for x in r["risks"]}

    def test_webview_is_flagged_with_the_site(self, both):
        web, gem = both
        assert "webview" in {x["rule"] for x in web["risks"]}
        assert "webview" in {x["rule"] for x in gem["risks"]}
        assert "chatgpt.com" in next(x["text"] for x in web["risks"] if x["rule"] == "webview")
        assert "gemini.google.com" in next(x["text"] for x in gem["risks"] if x["rule"] == "webview")

    def test_permissions_only_in_draft(self, both):
        web, gem = both
        assert set(_types(web)) == {"Photos", "Voice or sound recordings", "Files and docs"}
        assert set(_types(gem)) == {"Voice or sound recordings", "Files and docs"}
        assert all(level == "low" for level in _types(web).values())

    def test_androidx_noise_is_not_counted(self, both):
        web, _ = both
        assert "Precise location" not in _types(web)
        assert any(n["sdk"] == "Obfuscated code" for n in web["data_safety"]["needs_review"])  # clipboard
