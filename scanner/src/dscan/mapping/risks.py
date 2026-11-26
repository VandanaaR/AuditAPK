"""Risk flags. Each rule states a fact from the scan; none claims a policy outcome."""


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
    for p in sdks_possible:
        risks.append({"level": "info", "rule": "possible_sdk",
                      "text": f"Possible {p['name']}: only indirect packages were found. Confirm in your build file."})
    if net.get("allow_backup") == "true":
        risks.append({"level": "low", "rule": "allow_backup",
                      "text": "allowBackup is true, so app data can be included in device backups. Check this is intended."})
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(risks, key=lambda r: order[r["level"]])
