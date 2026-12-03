"""Tests for the Play-declaration comparison. Run: python -m pytest scanner/tests -q"""
import pytest

from dscan import compare

FLASHLIGHT = """Data safety
Data shared
Data that may be shared with other companies or organizations
App activity
App interactions
expand_less
Data shared and for what purpose
info
App interactions
App functionality, Analytics, Advertising or marketing
Device or other IDs
Device or other IDs
App info and performance
Crash logs
Data collected
Data this app may collect
App activity
App interactions
Device or other IDs
Device or other IDs
Device or other IDs · Optional
App info and performance
Crash logs
Security practices
Data is encrypted in transit
"""

NONE_DECLARED = """The developer says that this app doesn't collect or share any user data.
No data shared with third parties
No data collected
The developer says this app doesn’t collect user data
"""


def _result(detected, sdks=None, risks=None, minified=False):
    return {"data_safety": {"detected": detected}, "sdks_matched": sdks or [], "risks": risks or [],
            "minified": {"is_minified": minified}}


def _row(t, level):
    return {"type": t, "level": level, "status": level, "evidence": [{"source": "x"}]}


def test_parse_sections():
    p = compare.parse_play_text(FLASHLIGHT)
    assert p["sections"] and not p["declared_none"]
    assert p["shared"] == ["App interactions", "Crash logs", "Device or other IDs"]
    assert p["collected"] == ["App interactions", "Crash logs", "Device or other IDs"]


def test_parse_declared_none_with_curly_apostrophe():
    p = compare.parse_play_text(NONE_DECLARED)
    assert p["declared_none"] and p["collected"] == [] and p["shared"] == []


def test_parse_ignores_prose_and_unknown_lines():
    p = compare.parse_play_text("Name your price\nThis app has a Name field\nEmails\nrandom")
    assert p["collected"] == ["Emails"]          # only whole lines that are a Play data type


def test_parse_empty_and_huge():
    assert compare.parse_play_text("")["collected"] == []
    assert compare.parse_play_text("Emails\n" * 100000)["collected"] == ["Emails"]


def test_compare_headline_when_declared_none():
    r = _result([_row("Device or other IDs", "high"), _row("Approximate location", "medium")])
    c = compare.compare(r, compare.parse_play_text(NONE_DECLARED))
    assert "no data is collected or shared" in c["headline"]
    assert [i["type"] for i in c["likely_not_declared"]] == ["Device or other IDs"]
    assert [i["type"] for i in c["possible_not_declared"]] == ["Approximate location"]


def test_compare_matches_and_declared_without_evidence():
    r = _result([_row("App interactions", "high"), _row("Photos", "low")])
    c = compare.compare(r, compare.parse_play_text(FLASHLIGHT))
    assert [i["type"] for i in c["matched"]] == ["App interactions"]
    assert c["declared_no_evidence"] == ["Crash logs", "Device or other IDs"]
    assert [i["type"] for i in c["capability_not_declared"]] == ["Photos"]
    assert not c["likely_not_declared"]
    assert c["headline"].startswith("No gaps")


def test_compare_notes_for_shared_ads_and_minified():
    ads = {"name": "Google Mobile Ads SDK (AdMob)", "entry": {"sharing_note": "Vendor says collects AND shares"}}
    r = _result([], sdks=[ads], risks=[{"rule": "unverified_ad_sdks"}], minified=True)
    c = compare.compare(r, {"collected": ["Emails"], "shared": [], "declared_none": False, "sections": True})
    assert len(c["notes"]) == 3
    assert any("shares data" in n for n in c["notes"])


def test_pasted_text_is_never_echoed():
    p = compare.parse_play_text("<script>alert(1)</script>\nEmails\n")
    c = compare.compare(_result([]), p)
    assert "script" not in str(c).lower()


def test_torch_app_camera_not_photos_and_no_duplicate_evidence():
    import json, pathlib, pytest
    from dscan.scan import run_scan
    from dscan.analyze import analyze
    fx = pathlib.Path(__file__).parent / "fixtures"
    apks = list(fx.glob("*lashlight*.apk"))
    if not apks:
        pytest.skip("flashlight fixture not present")
    res = analyze(run_scan(str(apks[0])))
    ds = res["data_safety"]
    assert "Photos" not in {r["type"] for r in ds["detected"]}
    for r in ds["detected"]:
        keys = [(e["kind"], e["source"], e["condition"]) for e in r["evidence"]]
        assert len(keys) == len(set(keys))
