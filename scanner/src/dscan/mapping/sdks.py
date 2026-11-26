"""Match the packages found in an APK against the SDK knowledge base."""


def _under(pkg, prefix):
    return pkg == prefix or pkg.startswith(prefix + ".")


def match_sdks(packages, kb):
    """Return (matched, possible). `matched` = strong package match; `possible` = weak signal only."""
    matched, possible = [], []
    for sdk in kb["sdks"]:
        excl = sdk.get("exclude_prefixes", [])
        hits = sorted(p for p in packages
                      if any(_under(p, pre) for pre in sdk["package_prefixes"])
                      and not any(_under(p, ex) for ex in excl))
        if hits:
            matched.append({"id": sdk["id"], "name": sdk["name"], "status": sdk["status"],
                            "matched_packages": hits[:8], "entry": sdk})
            continue
        weak = sorted(p for p in packages
                      if any(_under(p, pre) for pre in sdk.get("weak_prefixes", [])))
        if weak:
            possible.append({"id": sdk["id"], "name": sdk["name"], "matched_packages": weak[:8],
                             "reason": sdk.get("notes", "Only indirect packages were found.")})
    return matched, possible
