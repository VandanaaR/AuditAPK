"""Risk flags. Each rule states a fact from the scan; none claims a policy outcome."""


# Ad, mediation and attribution SDKs that AuditAPK does NOT yet have verified data for.
# Only the package prefix is used to spot them; what they collect is not claimed here.
KNOWN_UNVERIFIED = [
    ("com.applovin.sdk", "AppLovin"), ("com.applovin.adview", "AppLovin"),
    ("com.facebook.ads", "Meta Audience Network"),
    ("com.vungle", "Vungle/Liftoff"), ("com.adjust.sdk", "Adjust"),
    ("com.mbridge", "Mintegral"), ("com.chartboost", "Chartboost"),
    ("com.fyber", "Fyber"), ("com.amazon.device.ads", "Amazon Ads"),
    ("com.safedk", "SafeDK (AppLovin)"), ("com.bytedance.sdk", "Pangle"),
    ("com.inmobi", "InMobi"), ("com.mopub", "MoPub"),
    ("com.smaato", "Smaato"), ("net.pubnative", "PubNative/HyBid"), ("io.bidmachine", "BidMachine"),
    ("com.hyprmx", "HyprMX"), ("com.qq.e", "Tencent GDT"), ("com.tapjoy", "Tapjoy"),
    ("com.moloco", "Moloco"), ("com.startapp", "Start.io"), ("com.yandex.mobile.ads", "Yandex Ads"),
    ("com.kochava", "Kochava"), ("io.branch", "Branch"), ("com.singular", "Singular"),
    ("io.appmetrica", "AppMetrica"), ("com.yandex.metrica", "AppMetrica"),
]


SMS_CALL_PERMS = {"android.permission." + n for n in (
    "READ_SMS", "RECEIVE_SMS", "SEND_SMS", "RECEIVE_MMS", "RECEIVE_WAP_PUSH", "READ_CALL_LOG", "WRITE_CALL_LOG",
    "PROCESS_OUTGOING_CALLS")}


def find_risks(result, sdks_matched, sdks_possible):
    risks = []
    net = result["network"]
    ids = {m["id"] for m in sdks_matched}

    if net.get("debuggable") == "true":
        risks.append({"level": "high", "rule": "debuggable",
                      "text": "The app is marked debuggable. This is a debug build; do not release it."})
    if net.get("uses_cleartext_traffic") == "true":
        risks.append({"level": "high", "rule": "cleartext",
                      "text": "The app explicitly allows unencrypted HTTP traffic."})
    mini = result.get("minified", {})
    if mini.get("is_minified"):
        risks.append({"level": "medium", "rule": "minified",
                      "text": f"This build is minified: {mini['obfuscated_packages']} of {mini['total_packages']} "
                              "package names are renamed (a, b, c...). SDK detection is limited, so 'no SDKs found' "
                              "does NOT mean none are present. Scan a debug or unminified build of the same app "
                              "for a fuller list."})
    perms = set(result["permissions"])
    sms_calls = sorted(x.split(".")[-1] for x in perms if x in SMS_CALL_PERMS)
    if sms_calls:
        risks.append({"level": "medium", "rule": "sms_call_log",
                      "text": "The app requests SMS or call log permissions (" + ", ".join(sms_calls) + "). Google Play "
                              "restricts these: the app must be actively registered as the default SMS, Phone or "
                              "Assistant handler, unless Google's list of permitted uses and exceptions applies. "
                              "Check that your app qualifies."})
    if "android.permission.QUERY_ALL_PACKAGES" in perms:
        risks.append({"level": "medium", "rule": "query_all_packages",
                      "text": "The app requests QUERY_ALL_PACKAGES, which gives broad visibility of the apps installed "
                              "on the device. Google Play restricts this permission to specific use cases. If the app "
                              "reads the list, 'Installed apps' belongs in your Data safety form."})
    if "android.permission.MANAGE_EXTERNAL_STORAGE" in perms:
        risks.append({"level": "medium", "rule": "all_files_access",
                      "text": "The app requests 'All files access' (MANAGE_EXTERNAL_STORAGE). Google Play requires "
                              "an access review before publishing, and the app must clearly prompt users to enable it."})
    if "android.permission.ACCESS_BACKGROUND_LOCATION" in perms:
        risks.append({"level": "medium", "rule": "background_location",
                      "text": "The app requests background location. Google Play may reject apps that use it without "
                              "compelling justification, and it is Precise location in the Data safety form."})
    sp = set(result.get("service_permissions", []))
    if "android.permission.BIND_VPN_SERVICE" in sp:
        risks.append({"level": "medium", "rule": "vpn_service",
                      "text": "The app declares a VPN service. Google Play only allows VpnService for apps that have "
                              "VPN as their core functionality."})
    if "android.permission.BIND_ACCESSIBILITY_SERVICE" in sp:
        risks.append({"level": "medium", "rule": "accessibility_service",
                      "text": "The app declares an accessibility service. Google Play requires the use of the "
                              "Accessibility API to be documented in the Play listing."})
    libs = result.get("native_libs", [])
    if libs:
        risks.append({"level": "info", "rule": "native_code",
                      "text": f"The app contains {len(libs)} native librar{'y' if len(libs) == 1 else 'ies'} "
                              f"({', '.join(libs[:5])}{'...' if len(libs) > 5 else ''}). A static scan cannot see what "
                              "native code does, so data collected there is not in this report."})
    wv = [c for c in result["dex"]["sensitive_calls"] if c.get("behavior") == "webview"
          and c["called_by"] != "framework library only"]
    if wv:
        sites = [u for u in result["network"]["urls_found"]
                 if u.startswith("https://") and "schemas.android.com" not in u][:4]
        risks.append({"level": "info", "rule": "webview",
                      "text": ("The app's own code" if any(c["app_callers"] for c in wv) else "Library code (not your own code)") + " loads web content in a WebView. Data handled by the websites it opens is not "
                              "visible to a static scan. Sites referenced in the code include: "
                              + (", ".join(sites) or "none found") + ". Check what those sites collect."})
    for m in sdks_matched:
        if m["status"] != "verified":
            risks.append({"level": "medium", "rule": "unverified_sdk",
                          "text": f"{m['name']} was detected but its data collection is not verified. "
                                  "Check the vendor's documentation before you fill the form."})
    if "google_mobile_ads" in ids:
        risks.append({"level": "info", "rule": "ads_sdk",
                      "text": "The Google Mobile Ads SDK is present. Its vendor page says it collects AND shares "
                              "IP address, product interactions, diagnostics and device or account IDs. "
                              "Make sure your 'shared' answers and the Advertising purpose reflect this."})
    pk = result["dex"]["packages"]
    seen = sorted({name for pre, name in KNOWN_UNVERIFIED if any(x == pre or x.startswith(pre + ".") for x in pk)})
    if seen:
        risks.append({"level": "medium", "rule": "unverified_ad_sdks",
                      "text": "Ad, mediation or attribution SDKs were found that AuditAPK has no verified data for: "
                              + ", ".join(seen) + ". They usually collect device IDs, IP address and app activity and "
                              "share them with partners. They are NOT in the draft sheet, so check each vendor's "
                              "documentation before you fill the form."})
    for p in sdks_possible:
        risks.append({"level": "info", "rule": "possible_sdk",
                      "text": f"Possible {p['name']}: only indirect packages were found. Confirm in your build file."})
    if net.get("allow_backup") == "true":
        risks.append({"level": "low", "rule": "allow_backup",
                      "text": "allowBackup is true, so app data can be included in device backups. Check this is intended."})
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(risks, key=lambda r: order[r["level"]])
