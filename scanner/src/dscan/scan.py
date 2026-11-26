"""Phase 1 scanner: APK in, facts out. Standard library only."""
import collections
import json
import os
import re
import zipfile

from .axml import parse_manifest
from .dex import Dex
from .mapping.data_safety import build_draft
from .mapping.risks import find_risks
from .mapping.sdks import match_sdks

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data")
DEX_NAME = re.compile(r"^classes\d*\.dex$")
URL_RE = re.compile(r"^https?://[\w.-]+(:\d+)?(/\S*)?$")
MAX_URLS = 200
# Standard platform libraries that mention many sensitive APIs without the app using them.
FRAMEWORK_PREFIXES = ("androidx.", "android.", "kotlin.", "kotlinx.", "java.", "javax.")


class ScanError(Exception):
    """Raised with a message that is safe to show to a user."""


def load_json(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def _open_apk(path):
    if path.lower().endswith(".aab"):
        raise ScanError("AAB files are not supported yet. Upload an APK "
                        "(bundletool can convert an AAB to a universal APK).")
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise ScanError("This file is not a valid APK (not a zip archive).")
    if "AndroidManifest.xml" not in z.namelist():
        raise ScanError("No AndroidManifest.xml found. This is not an Android APK.")
    return z


def _manifest_facts(z):
    try:
        elements = parse_manifest(z.read("AndroidManifest.xml"))
    except Exception:
        raise ScanError("Could not read the app manifest. The file may be damaged or protected.")
    root, app, sdk = {}, {}, {}
    perms, comps = [], collections.defaultdict(list)
    for tag, a in elements:
        if tag == "manifest":
            root = a
        elif tag == "application":
            app = a
        elif tag == "uses-sdk":
            sdk = a
        elif tag in ("uses-permission", "uses-permission-sdk-23") and a.get("name"):
            perms.append(a["name"])
        elif tag in ("activity", "service", "receiver", "provider") and a.get("name"):
            comps[tag].append(a["name"])
    return root, app, sdk, sorted(set(perms)), dict(comps)


def _prefix(class_desc, depth=3):
    parts = class_desc[1:-1].replace("/", ".").split(".")
    if len(parts) <= depth:
        return ".".join(parts[:-1]) or parts[0]
    return ".".join(parts[:depth])


def _dex_facts(z, own_package, api_rules):
    rule_index = collections.defaultdict(list)           # class -> rules
    for r in api_rules:
        rule_index[r["class"]].append(r)

    prefixes = collections.Counter()
    packages = set()
    class_count = 0
    calls = {}                                           # rule id -> dict
    urls = set()
    own = own_package or ""

    for name in z.namelist():
        if not DEX_NAME.match(name):
            continue
        dex = Dex(z.read(name))
        for c in dex.classes():
            class_count += 1
            dotted = c[1:-1].replace("/", ".")
            packages.add(dotted.rsplit(".", 1)[0] if "." in dotted else dotted)
            prefixes[_prefix(c)] += 1
        wanted = {}                                       # method idx -> rule
        for idx, (cls, meth) in enumerate(dex.method_refs()):
            for rule in rule_index.get(cls, ()):
                if "*" in rule["methods"] or meth in rule["methods"]:
                    wanted[idx] = (rule, meth)
        for midx, callers in dex.callers_of(set(wanted)).items():
            rule, meth = wanted[midx]
            hit = calls.setdefault(rule["id"], {
                "rule": rule["id"], "data_type": rule["data_type"],
                "confidence": rule["confidence"], "note": rule.get("note", ""),
                "methods": set(), "app_callers": set(), "library_callers": set()})
            hit["methods"].add(meth)
            for c in callers:
                dotted = c[1:-1].replace("/", ".")
                is_app = bool(own) and (dotted == own or dotted.startswith(own + "."))
                hit["app_callers" if is_app else "library_callers"].add(dotted)
        for s in dex.strings():
            if len(urls) < MAX_URLS and 8 < len(s) < 300 and URL_RE.match(s):
                urls.add(s)

    libs = [{"prefix": p, "classes": n} for p, n in prefixes.most_common()
            if not (own and (p == own or p.startswith(own + ".") or own.startswith(p + ".")))]
    sensitive = []
    for hit in calls.values():
        hit["methods"] = sorted(hit["methods"])
        hit["app_callers"] = sorted(hit["app_callers"])[:20]
        hit["library_callers"] = sorted(hit["library_callers"])[:20]
        only_framework = (not hit["app_callers"] and hit["library_callers"] and
                          all(c.startswith(FRAMEWORK_PREFIXES) for c in hit["library_callers"]))
        hit["called_by"] = ("framework library only" if only_framework else
                            "app" if hit["app_callers"] and not hit["library_callers"] else
                            "app and library" if hit["app_callers"] else "third-party library")
        if only_framework:
            hit["confidence"] = "low"
        sensitive.append(hit)
    return {
        "class_count": class_count,
        "package_count": len(packages),
        "packages": sorted(packages),
        "library_prefixes": libs,
        "sensitive_calls": sorted(sensitive, key=lambda h: h["rule"]),
        "urls": sorted(urls),
    }


def run_scan(path):
    """Scan an APK and return a JSON-serialisable dict."""
    z = _open_apk(path)
    with z:
        root, app, sdk, perms, comps = _manifest_facts(z)
        package = root.get("package", "")
        dex = _dex_facts(z, package, load_json("api_map.json"))
        native = sorted({n.split("/")[1] for n in z.namelist()
                         if n.startswith("lib/") and n.endswith(".so") and n.count("/") >= 2})
        native_libs = sorted({os.path.basename(n) for n in z.namelist()
                              if n.startswith("lib/") and n.endswith(".so")})
    result = {
        "package": package,
        "version_name": root.get("versionName", ""),
        "version_code": root.get("versionCode", ""),
        "min_sdk": sdk.get("minSdkVersion", ""),
        "target_sdk": sdk.get("targetSdkVersion", ""),
        "permissions": perms,
        "components": comps,
        "dex": dex,
        "native_abis": native,
        "native_libs": native_libs,
        "network": {
            "uses_cleartext_traffic": app.get("usesCleartextTraffic"),
            "debuggable": app.get("debuggable"),
            "allow_backup": app.get("allowBackup"),
            "network_security_config": app.get("networkSecurityConfig"),
            "urls_found": dex["urls"],
        },
    }
    pkgs = set(dex["packages"])
    for names in comps.values():
        pkgs.update(n.rsplit(".", 1)[0] for n in names if "." in n)
    kb = load_json("sdk_kb.json")
    matched, possible = match_sdks(sorted(pkgs), kb)
    result["sdks_matched"] = matched
    result["sdks_possible"] = possible
    result["data_safety"] = build_draft(result, matched, load_json("permission_map.json"),
                                        load_json("play_taxonomy.json"))
    result["risks"] = find_risks(result, matched, possible)
    return result

