"""Build a DRAFT Data Safety sheet from scan evidence. Never says 'compliant'."""

FRAMEWORK_PREFIXES = ("androidx.", "android.", "kotlin.", "kotlinx.", "java.", "javax.")
LEVEL_RANK = {"low": 0, "medium": 1, "high": 2}
STATUS = {
    "high": "Likely collected",
    "medium": "Possibly collected (depends on how your app uses it)",
    "low": "Capability only: a permission, not evidence of collection",
}
NOT_DETECTED_NOTE = ("Nothing detected. A static scan cannot see data collected by your own servers, "
                     "data users type in, or code loaded at run time.")


def _type_index(taxonomy):
    return {t: cat for cat, types in taxonomy["categories"].items() for t in types}


HEALTH_PREFIX = "android.permission.health."
FITNESS_WORDS = ("STEPS", "DISTANCE", "EXERCISE", "CALORIES", "FLOORS", "SPEED", "POWER", "ELEVATION", "WHEELCHAIR",
                 "ACTIVITY", "VO2")


def build_draft(result, sdks_matched, perm_map, taxonomy):
    type_cat = _type_index(taxonomy)
    rows, unmapped, review = {}, [], []

    def add(play_type, level, kind, source, detail, condition=None, purposes=()):
        if play_type not in type_cat:       # never drop evidence silently
            unmapped.append({"sdk": source, "detail": f"{detail} (unrecognised Play data type: {play_type})",
                             "condition": condition or "detected in code"})
            return
        row = rows.setdefault(play_type, {
            "category": type_cat.get(play_type, "Other"), "type": play_type, "level": "low",
            "evidence": [], "suggested_purposes": [], "sdks": []})
        if not any(e["kind"] == kind and e["source"] == source and e["condition"] == condition
                   for e in row["evidence"]):
            row["evidence"].append({"kind": kind, "source": source, "detail": detail,
                                    "condition": condition, "level": level})
        if LEVEL_RANK[level] > LEVEL_RANK[row["level"]]:
            row["level"] = level
        for p in purposes:
            if p not in row["suggested_purposes"]:
                row["suggested_purposes"].append(p)
        if kind == "sdk" and source not in row["sdks"]:
            row["sdks"].append(source)

    # 1. SDKs with a verified vendor disclosure
    for m in sdks_matched:
        e = m["entry"]
        if m["status"] != "verified":
            review.append({"sdk": m["name"],
                           "text": e.get("notes") or "Detected, but AuditAPK has not verified what it collects."})
            continue
        for d in e["data"]:
            level = "high" if d["condition"] == "automatic" else "medium"
            if d["play_type"] is None:
                unmapped.append({"sdk": m["name"], "detail": d["detail"], "condition": d["condition"]})
            else:
                add(d["play_type"], level, "sdk", m["name"], d["detail"], d["condition"],
                    e.get("suggested_purposes", ()))

    # 2. Sensitive API calls
    obfuscated = {}
    for c in result["dex"]["sensitive_calls"]:
        if c["called_by"] == "framework library only" or c.get("behavior"):
            continue                       # androidx noise, or a behaviour (WebView) handled in risks
        if c["blocked_by_missing_permission"]:
            continue                       # the app does not hold the permission this API needs
        non_framework = [x for x in c["library_callers"] if not x.startswith(FRAMEWORK_PREFIXES)]
        who = (c["app_callers"] or non_framework or c["library_callers"] or ["unknown"])[0]
        if c["called_by"].startswith("obfuscated"):
            obfuscated.setdefault(c["rule"], (c.get("note", ""), who))
            continue
        if c["play_type"] is None:
            unmapped.append({"sdk": f"API call {c['rule']} from {who}",
                             "detail": (c.get("note") or c["rule"]) + " (no clear Play data type)",
                             "condition": "detected in code"})
            continue
        add(c["play_type"], c["confidence"], "api", f"{c['rule']} called by {who}", c.get("note", ""), None)
    for rule_id, (note, who) in sorted(obfuscated.items()):
        review.append({"sdk": "Obfuscated code",
                       "text": f"{rule_id} ({note}) is referenced from obfuscated class {who}. AuditAPK cannot "
                               "tell whether this is your code or a library, so it is not counted."})

    # 3. Permissions: capability only
    perms = set(result["permissions"])
    torch_only = ("android.permission.FLASHLIGHT" in perms and "android.permission.CAMERA" in perms
                  and "android.permission.RECORD_AUDIO" not in perms
                  and not any(c.get("rule") in ("camera_capture",) for c in result["dex"]["sensitive_calls"]))
    for p in result["permissions"]:
        pm = perm_map.get(p)
        if p.startswith(HEALTH_PREFIX):
            kind = p[len(HEALTH_PREFIX):].upper().replace("READ_", "").replace("WRITE_", "")
            fit = any(k in kind for k in FITNESS_WORDS)
            add("Fitness info" if fit else "Health info", "low", "permission", p,
                "Health Connect permission. Google's definitions: Fitness info is exercise or other physical "
                "activity; Health info is medical records or symptoms. Pick the one that fits your data.")
            continue
        if p == "android.permission.CAMERA" and torch_only:
            review.append({"sdk": "Camera permission",
                           "text": "The app declares CAMERA together with FLASHLIGHT, which usually means it only "
                                   "switches the torch on. Not listed as Photos. If the app also takes photos, add Photos yourself."})
            continue
        if pm and not p.startswith("_"):
            add(pm["play_type"], "low", "permission", p, "Permission declared in the manifest")

    detected = []
    for cat, types in taxonomy["categories"].items():
        for t in types:
            if t in rows:
                r = rows[t]
                r["status"] = STATUS[r["level"]]
                detected.append(r)
    not_detected = [t for types in taxonomy["categories"].values() for t in types if t not in rows]

    net = result["network"]
    if net.get("uses_cleartext_traffic") == "true":
        enc = ("Not determined. The app permits unencrypted HTTP (see risk flags), but that setting only covers HTTP "
               "requests, not other protocols such as mail (IMAP/SMTP). Check each connection.")
    else:
        enc = ("Not determined. " +
               ("Google SDKs say their own traffic is encrypted, but your app's own servers must also use HTTPS."
                if any(m["entry"].get("vendor") == "Google" and m["status"] == "verified" for m in sdks_matched)
                else "Check that every server your app talks to uses HTTPS."))
    return {
        "disclaimer": "DRAFT for human review. Not a compliance certificate. You are responsible "
                      "for the final Data safety declaration.",
        "detected": detected,
        "needs_your_decision": unmapped,
        "needs_review": review,
        "not_detected": not_detected,
        "not_detected_note": NOT_DETECTED_NOTE,
        "encryption_in_transit": enc,
        "purposes_note": "Suggested purposes are AuditAPK's reading of each vendor's stated purpose. Confirm them.",
    }
