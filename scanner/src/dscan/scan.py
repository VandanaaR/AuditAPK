"""Phase 1 scanner: APK in, facts out. Standard library only."""
import collections
import json
import os
import re
import zipfile

from .axml import parse_manifest, parse_manifest_proto
from .dex import Dex
from .analyze import analyze

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data")
DEX_NAME = re.compile(r"^(?:[^/]+/dex/)?classes\d*\.dex$")      # APK root, or <module>/dex/ in an AAB
AAB_MANIFEST = re.compile(r"^[^/]+/manifest/AndroidManifest\.xml$")
NATIVE_LIB = re.compile(r"^(?:[^/]+/)?lib/([^/]+)/([^/]+\.so)$")
URL_RE = re.compile(r"^https?://[\w.-]+(:\d+)?(/\S*)?$")
MAX_URLS = 200


class ScanError(Exception):
    """Raised with a message that is safe to show to a user."""


def load_json(name):
    with open(os.path.join(DATA_DIR, name), encoding="utf-8") as f:
        return json.load(f)


def _open_apk(path):
    try:
        z = zipfile.ZipFile(path)
    except zipfile.BadZipFile:
        raise ScanError("This file is not a valid APK or AAB (not a zip archive).")
    names = z.namelist()
    if "AndroidManifest.xml" not in names and "base/manifest/AndroidManifest.xml" not in names:
        raise ScanError("No AndroidManifest.xml found. This is not an Android APK or AAB.")
    return z


def _manifest_facts(z):
    names = z.namelist()
    try:
        if "AndroidManifest.xml" in names:
            parsed = [parse_manifest(z.read("AndroidManifest.xml"))]
        else:                                           # .aab: base module first, then feature modules
            mans = ["base/manifest/AndroidManifest.xml"] + sorted(
                n for n in names if AAB_MANIFEST.match(n) and not n.startswith("base/"))
            parsed = [parse_manifest_proto(z.read(n)) for n in mans if n in names]
    except Exception:
        raise ScanError("Could not read the app manifest. The file may be damaged or protected.")
    root, app, sdk = {}, {}, {}
    perms, comps = [], collections.defaultdict(list)
    svc_perms = set()
    for i, elements in enumerate(parsed):
        for tag, a in elements:
            if i == 0 and tag == "manifest":
                root = a
            elif i == 0 and tag == "application":
                app = a
            elif i == 0 and tag == "uses-sdk":
                sdk = a
            elif tag in ("uses-permission", "uses-permission-sdk-23") and a.get("name"):
                perms.append(a["name"])
            elif tag in ("activity", "service", "receiver", "provider") and a.get("name"):
                name = a["name"]
                if name.startswith(".") and root.get("package"):
                    name = root["package"] + name
                comps[tag].append(name)
                if tag == "service" and a.get("permission"):
                    svc_perms.add(a["permission"])
    return root, app, sdk, sorted(set(perms)), dict(comps), sorted(svc_perms)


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
                "rule": rule["id"], "methods": set(), "app_callers": set(), "library_callers": set()})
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
        root, app, sdk, perms, comps, svc_perms = _manifest_facts(z)
        package = root.get("package", "")
        dex = _dex_facts(z, package, load_json("api_map.json"))
        hits = [NATIVE_LIB.match(n) for n in z.namelist()]
        native = sorted({m.group(1) for m in hits if m})
        native_libs = sorted({m.group(2) for m in hits if m})
        is_bundle = "AndroidManifest.xml" not in z.namelist()
    result = {
        "package": package,
        "version_name": root.get("versionName", ""),
        "version_code": root.get("versionCode", ""),
        "min_sdk": sdk.get("minSdkVersion", ""),
        "target_sdk": sdk.get("targetSdkVersion", ""),
        "permissions": perms,
        "components": comps,
        "service_permissions": svc_perms,
        "dex": dex,
        "format": "aab" if is_bundle else "apk",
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
    return analyze(result)
