"""Plain-text (Markdown) report for a scan result."""


def render(result):
    ds = result["data_safety"]
    out = [f"# AuditAPK report: {result['package']} {result['version_name']}", "",
           f"> {ds['disclaimer']}", "",
           f"Target SDK {result['target_sdk']}, minimum SDK {result['min_sdk']}.", ""]

    out += ["## Risk flags", ""]
    out += [f"- **{r['level'].upper()}**: {r['text']}" for r in result["risks"]] or ["- None found."]

    out += ["", "## SDKs found", ""]
    for m in result["sdks_matched"]:
        tag = "" if m["status"] == "verified" else " (NOT VERIFIED)"
        out.append(f"- **{m['name']}**{tag}: {', '.join(m['matched_packages'][:3])}")
    for p in result["sdks_possible"]:
        out.append(f"- Possible: {p['name']} ({', '.join(p['matched_packages'][:2])})")
    if not result["sdks_matched"] and not result["sdks_possible"]:
        out.append("- None recognised from AuditAPK's knowledge base."
                   + (" This build is minified, so detection is limited." if result["minified"]["is_minified"] else ""))
    if result["other_libraries"]:
        out += ["", "### Other libraries detected (not in the knowledge base, not checked)", ""]
        out += [f"- `{o['root']}` ({o['packages']} packages)" for o in result["other_libraries"][:15]]

    out += ["", "## Draft Data safety sheet", "",
            "| Category | Data type | Status | Suggested purposes | Evidence |", "| --- | --- | --- | --- | --- |"]
    for r in ds["detected"]:
        ev = "; ".join(f"{e['source']}" + (f" ({e['condition']})" if e["condition"] else "")
                       for e in r["evidence"][:3])
        out.append(f"| {r['category']} | {r['type']} | {r['status']} | "
                   f"{', '.join(r['suggested_purposes']) or '-'} | {ev} |")
    if not ds["detected"]:
        out.append("| - | - | Nothing detected | - | - |")

    if ds["needs_your_decision"]:
        out += ["", "### Needs your decision (no clear Play data type)", ""]
        out += [f"- {u['sdk']}: {u['detail']} ({u['condition']})" for u in ds["needs_your_decision"]]
    if ds["needs_review"]:
        out += ["", "### Needs review", ""] + [f"- {n['sdk']}: {n['text']}" for n in ds["needs_review"]]

    c = result.get("comparison")
    if c and not c.get("unreadable"):
        out += ["", "## Compared with your Play declaration", "", f"**{c['headline']}**", ""]
        for title, key in (("Found by the scan, not declared", "likely_not_declared"),
                           ("Possible, not declared", "possible_not_declared"),
                           ("Declared and found", "matched"),
                           ("Declared, no evidence in the scan", "declared_no_evidence"),
                           ("Only a permission, not declared", "capability_not_declared")):
            items = c[key]
            if items:
                names = [i["type"] if isinstance(i, dict) else i for i in items]
                out.append(f"- **{title}:** {', '.join(names)}")
        out += [f"- Note: {n}" for n in c["notes"]]
    out += ["", f"**Encrypted in transit:** {ds['encryption_in_transit']}", "",
            f"**Not detected ({len(ds['not_detected'])} data types):** {ds['not_detected_note']}", "",
            f"_{ds['purposes_note']}_", ""]
    return "\n".join(out)
