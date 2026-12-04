"""Turn raw scan facts into conclusions: caller classes, minification, SDK matches, draft, risks.

Kept separate from scan.py so old JSON reports can be re-analysed with newer rules:
    from dscan.analyze import analyze; analyze(json.load(open("report.json")))
"""
import json
import os

from .mapping.data_safety import build_draft
from .mapping.risks import find_risks
from .mapping.sdks import match_sdks

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data")

FRAMEWORK_ROOTS = ("androidx", "android", "kotlin", "kotlinx", "java", "javax", "dalvik", "sun", "jdk", "libcore")
FRAMEWORK_PREFIXES = tuple(r + "." for r in FRAMEWORK_ROOTS) + ("io.flutter.", "com.unity3d.player.")   # Flutter engine: user-initiated paste etc.
TLD_ROOTS = {"com", "org", "net", "io", "dev", "app", "me", "co", "ai", "it", "de", "fr", "uk", "nl"}
IGNORE_LIBS = ("com.android","com.pairip","bitter","org.json", "org.xmlpull", "org.xml", "org.w3c", "org.chromium", "org.apache.http", "org.apache.harmony",
               "com.google.android", "com.google.firebase", "com.google.firestore", "com.google.ads", "com.google.cloud",
               "com.google.rpc", "com.google.api", "com.google.apphosting", "com.google.geo", "com.google.type",
               "com.google.longrunning", "com.google.logging", "com.google.protobuf", "com.google.j2objc",
               "com.google.errorprone", "com.google.common", "org.checkerframework", "org.jetbrains",
               "org.intellij", "org.codehaus", "org.jspecify")
CONF_RANK = {"low": 0, "medium": 1, "high": 2}


def _load(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def is_obfuscated(dotted):
    """True for names like 'i.z', 'ic7', 'a0.b' that R8/ProGuard produce.

    A heuristic: the first segment is 3 characters or fewer, is not a common domain root,
    and every segment is 3 characters or fewer. Inner-class suffixes ('$a') are ignored.
    """
    parts = dotted.split("$")[0].split(".")
    if len(parts) > 1 and (parts[0] in TLD_ROOTS or parts[0] in FRAMEWORK_ROOTS):
        return False                    # com.x.y, org.a.b are real domain-style names
    if len(parts) == 1 and parts[0] in FRAMEWORK_ROOTS:
        return False
    return all(0 < len(p) <= 3 for p in parts)


def _is_framework(dotted):
    return dotted.startswith(FRAMEWORK_PREFIXES)


def classify_calls(result, rules):
    perms = set(result["permissions"])
    for hit in result["dex"]["sensitive_calls"]:
        rule = rules.get(hit["rule"], {})
        hit["play_type"] = rule.get("play_type")
        hit["data_type"] = rule.get("play_type") or ""      # kept for older readers of the JSON
        hit["behavior"] = rule.get("behavior")
        hit["note"] = rule.get("note", "")
        conf = rule.get("confidence", "medium")
        libs = hit["library_callers"]
        fw = [c for c in libs if _is_framework(c)]
        obf = [c for c in libs if c not in fw and is_obfuscated(c)]
        third = [c for c in libs if c not in fw and c not in obf]
        if hit["app_callers"] and not libs:
            who = "app"
        elif hit["app_callers"]:
            who = "app and library"
        elif third:
            who = "third-party library"
        elif obf:
            who = "obfuscated (app or library)"
            conf = min(conf, "medium", key=CONF_RANK.get)
        else:
            who = "framework library only"
            conf = "low"
        hit["called_by"] = who
        hit["blocked_by_missing_permission"] = False
        need = rule.get("requires_any_permission")
        if need and not perms.intersection(need):
            hit["blocked_by_missing_permission"] = True
            conf = "low"
        alt = rule.get("play_type_if_missing")
        if alt and alt["permission"] not in perms and hit["play_type"]:
            hit["play_type"] = alt["play_type"]
            hit["data_type"] = alt["play_type"]
        hit["confidence"] = conf


def minification(result):
    pkgs = [p for p in result["dex"]["packages"] if p.split(".")[0] not in FRAMEWORK_ROOTS]
    obf = [p for p in pkgs if is_obfuscated(p)]
    ratio = len(obf) / len(pkgs) if pkgs else 0.0
    return {"is_minified": ratio >= 0.5 and len(obf) >= 20, "obfuscated_packages": len(obf),
            "total_packages": len(pkgs), "ratio": round(ratio, 2)}


def other_libraries(result, matched, limit=20):
    own = result["package"]
    own_ns = ".".join(own.split(".")[:2])      # same company namespace = the app's own modules
    counts = {}
    for p in result["dex"]["packages"]:
        parts = p.split(".")
        if parts[0] in FRAMEWORK_ROOTS or is_obfuscated(p) or p == own or p.startswith(own + ".") \
                or own.startswith(p + ".") or (parts[0] in TLD_ROOTS and ".".join(parts[:2]) == own_ns) \
                or any(p == i or p.startswith(i + ".") for i in IGNORE_LIBS):
            continue
        if any(p.startswith(pre) for m in matched for pre in m["entry"]["package_prefixes"]):
            continue
        n = 3 if parts[:2] == ["com", "google"] else 2 if parts[0] in TLD_ROOTS else 1
        root = ".".join(parts[:n])
        if len(parts) == 1 and len(root) <= 3:
            continue                    # a lone short name is an obfuscated package, not a library
        counts[root] = counts.get(root, 0) + 1
    ranked = sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return [{"root": r, "packages": n} for r, n in ranked]


def analyze(result):
    """Add conclusions to a raw scan result (in place) and return it."""
    rules = {r["id"]: r for r in _load("api_map.json")}
    classify_calls(result, rules)
    result["minified"] = minification(result)

    pkgs = set(result["dex"]["packages"])
    for names in result["components"].values():
        pkgs.update(n.rsplit(".", 1)[0] for n in names if "." in n)
    matched, possible = match_sdks(sorted(pkgs), _load("sdk_kb.json"))
    result["sdks_matched"], result["sdks_possible"] = matched, possible
    result["other_libraries"] = other_libraries(result, matched)
    result["data_safety"] = build_draft(result, matched, _load("permission_map.json"),
                                        _load("play_taxonomy.json"))
    result["risks"] = find_risks(result, matched, possible)
    return result
