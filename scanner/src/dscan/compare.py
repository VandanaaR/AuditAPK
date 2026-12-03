"""Compare a scan with what the developer already declared on Google Play.

The developer pastes the text of the app's Data safety page. We read it line by line and only
keep lines that are exactly one of Play's data type names, so nothing the user pastes is ever
copied into a report. The result is a list of differences to review, not a verdict.
"""
import json
import os

DATA_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "data")
MAX_CHARS = 20000


def _taxonomy_types():
    with open(os.path.join(DATA_DIR, "play_taxonomy.json"), encoding="utf-8") as f:
        t = json.load(f)
    return [x for types in t["categories"].values() for x in types]


def parse_play_text(text):
    """Read pasted Play Data safety text.

    Returns {"collected": [...], "shared": [...], "declared_none": bool, "sections": bool}.
    """
    text = (text or "")[:MAX_CHARS]
    known = {t.lower(): t for t in _taxonomy_types()}
    collected, shared = set(), set()
    section = None
    saw_section = False
    lowered = text.lower().replace("’", "'")
    declared_none = any(p in lowered for p in (
        "doesn't collect or share any user data", "doesn't collect any user data",
        "no data collected", "this app doesn't collect user data"))
    for raw in text.splitlines():
        line = raw.strip()
        low = line.lower().replace("’", "'")
        if low in ("data shared", "data shared with third parties"):
            section, saw_section = "shared", True
            continue
        if low in ("data collected", "data this app may collect"):
            section, saw_section = "collected", True
            continue
        # "Device or other IDs · Optional" -> "Device or other IDs"
        for sep in ("·", " - ", "|"):
            if sep in line:
                line = line.split(sep)[0].strip()
        t = known.get(line.lower())
        if not t:
            continue
        if section == "shared":
            shared.add(t)
        else:
            collected.add(t)      # also the default when the user pasted a bare list
    return {"collected": sorted(collected), "shared": sorted(shared),
            "declared_none": declared_none and not (collected or shared), "sections": saw_section}


def compare(result, parsed):
    """Return the differences between the scan and the declaration."""
    declared = set(parsed["collected"]) | set(parsed["shared"])
    detected = {d["type"]: d for d in result["data_safety"]["detected"]}

    both, likely_missing, possible_missing, capability = [], [], [], []
    for t, d in detected.items():
        lvl = d["level"]
        if t in declared:
            both.append({"type": t, "status": d["status"]})
        elif lvl == "high":
            likely_missing.append({"type": t, "evidence": [e["source"] for e in d["evidence"][:3]]})
        elif lvl == "medium":
            possible_missing.append({"type": t, "evidence": [e["source"] for e in d["evidence"][:3]]})
        else:
            capability.append({"type": t, "evidence": [e["source"] for e in d["evidence"][:2]]})
    declared_no_evidence = sorted(t for t in declared if t not in detected)

    notes = []
    ads = [m for m in result["sdks_matched"] if "AND shares" in (m["entry"].get("sharing_note") or "")]
    if ads and not parsed["shared"]:
        notes.append(f"{', '.join(m['name'] for m in ads)} states that it collects and shares data, "
                     "but the declaration lists nothing as shared.")
    unv = next((r for r in result["risks"] if r["rule"] == "unverified_ad_sdks"), None)
    if unv:
        notes.append("Ad or attribution SDKs without verified data were found, so this comparison does "
                     "not cover what they collect. See the risk flags.")
    if result["minified"]["is_minified"]:
        notes.append("This build is minified, so SDKs may be missing from the scan and the "
                     "'declared but no evidence' list may be incomplete.")

    if parsed["declared_none"] and likely_missing:
        headline = (f"The developer declared that no data is collected or shared, but the scan found "
                    f"{len(likely_missing)} data type(s) that SDKs in the app collect automatically.")
    elif likely_missing:
        headline = (f"{len(likely_missing)} data type(s) that the app's SDKs collect automatically are "
                    "not in the declaration.")
    elif possible_missing:
        headline = (f"No likely gaps. {len(possible_missing)} data type(s) are possible but not "
                    "declared; check how your app uses its SDKs.")
    else:
        headline = "No gaps found between the scan and the declaration."
    return {"headline": headline, "declared_none": parsed["declared_none"], "matched": both,
            "likely_not_declared": likely_missing, "possible_not_declared": possible_missing,
            "capability_not_declared": capability, "declared_no_evidence": declared_no_evidence,
            "notes": notes, "declared_collected": parsed["collected"], "declared_shared": parsed["shared"]}
