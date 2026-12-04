"""Permission flags and Health Connect mapping, tested on small synthetic scan results."""
from dscan.analyze import _load
from dscan.mapping.data_safety import build_draft
from dscan.mapping.risks import find_risks


def fake(perms=(), svc=(), libs=()):
    return {"package": "com.example.app", "permissions": list(perms), "service_permissions": list(svc),
            "native_libs": list(libs), "minified": {"is_minified": False},
            "network": {"uses_cleartext_traffic": None, "debuggable": None, "allow_backup": "false",
                        "urls_found": []},
            "dex": {"sensitive_calls": [], "packages": []}}


def rules(r):
    return {x["rule"] for x in find_risks(r, [], [])}


def test_restricted_permission_flags():
    got = rules(fake(["android.permission.READ_SMS", "android.permission.QUERY_ALL_PACKAGES",
                      "android.permission.MANAGE_EXTERNAL_STORAGE", "android.permission.ACCESS_BACKGROUND_LOCATION"]))
    assert {"sms_call_log", "query_all_packages", "all_files_access", "background_location"} <= got


def test_service_permission_flags_and_native():
    got = rules(fake(svc=["android.permission.BIND_VPN_SERVICE", "android.permission.BIND_ACCESSIBILITY_SERVICE"],
                     libs=["libfoo.so"]))
    assert {"vpn_service", "accessibility_service", "native_code"} <= got


def test_ordinary_app_gets_none_of_them():
    got = rules(fake(["android.permission.INTERNET", "android.permission.CAMERA"]))
    assert not got & {"sms_call_log", "query_all_packages", "all_files_access", "background_location",
                      "vpn_service", "accessibility_service", "native_code"}


def test_flag_text_does_not_claim_a_violation():
    text = " ".join(x["text"] for x in find_risks(
        fake(["android.permission.READ_SMS", "android.permission.QUERY_ALL_PACKAGES"]), [], []))
    assert "violat" not in text.lower() and "will be rejected" not in text.lower()


def test_health_connect_permissions_map_to_health_or_fitness():
    perms = ["android.permission.health.READ_WEIGHT", "android.permission.health.WRITE_SLEEP",
             "android.permission.health.READ_STEPS", "android.permission.health.READ_EXERCISE"]
    d = build_draft(fake(perms), [], _load("permission_map.json"), _load("play_taxonomy.json"))
    rows = {r["type"]: r for r in d["detected"]}
    assert set(rows) == {"Health info", "Fitness info"}
    assert all(r["level"] == "low" for r in rows.values())     # permission only, never "likely collected"
    assert len(rows["Fitness info"]["evidence"]) == 2


def test_ad_sdks_with_vendor_data_are_verified_and_not_flagged_unverified():
    from dscan.analyze import match_sdks
    kb = _load("sdk_kb.json")
    pk = ["com.unity3d.ads", "com.appsflyer", "com.ironsource.mediationsdk", "com.applovin.sdk", "com.facebook.ads"]
    matched, _ = match_sdks(pk, kb)
    ids = {m["id"] for m in matched}
    assert {"unity_ads", "appsflyer", "ironsource"} <= ids
    assert all(m["entry"]["source_url"].startswith("https://") and m["entry"]["last_verified"] for m in matched)
    r = fake()
    r["dex"]["packages"] = pk
    text = " ".join(x["text"] for x in find_risks(r, matched, [])) 
    assert "AppLovin" in text and "Meta Audience Network" in text      # still unverified: no vendor mapping exists
    assert "Unity Ads" not in text and "ironSource" not in text and "AppsFlyer" not in text


def test_unity_and_ironsource_say_they_share_but_appsflyer_does_not_claim_it():
    kb = {e["id"]: e for e in _load("sdk_kb.json")["sdks"]}
    assert "AND shares" in kb["unity_ads"]["sharing_note"] and "AND shares" in kb["ironsource"]["sharing_note"]
    assert "AND shares" not in kb["appsflyer"]["sharing_note"]
