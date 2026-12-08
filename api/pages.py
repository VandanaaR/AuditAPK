"""HTML pages. Every string that comes from an APK is untrusted and is escaped here."""
from html import escape as _e

CSS = """
:root{--bg:#f6f7f9;--card:#fff;--ink:#14181f;--mute:#5b6472;--line:#e2e5ea;--accent:#1f5eff;
--high:#b42318;--high-bg:#fdecea;--med:#8a5a00;--med-bg:#fff3d6;--low:#475467;--low-bg:#eef0f3;
--info:#175cd3;--info-bg:#e8f0ff;--ok:#067647;--ok-bg:#e3f6ec}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--ink:#e8ebf0;--mute:#9aa4b2;--line:#2a303b;
--accent:#6c97ff;--high:#ff9b92;--high-bg:#3a1a18;--med:#ffcf70;--med-bg:#3a2d10;--low:#b6bfcc;--low-bg:#252b35;
--info:#8db4ff;--info-bg:#1a2a4a;--ok:#6ee0a0;--ok-bg:#12301f}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);
font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:980px;margin:0 auto;padding:24px 16px 64px}
header.top{display:flex;align-items:center;justify-content:space-between;margin-bottom:24px}
.brand{font-weight:700;font-size:20px;letter-spacing:-.01em;color:var(--ink);text-decoration:none}
.brand span{color:var(--accent)}
h1{font-size:28px;line-height:1.2;margin:0 0 8px;letter-spacing:-.02em}
h2{font-size:18px;margin:32px 0 12px}h3{font-size:15px;margin:20px 0 8px}
p{margin:0 0 12px}.mute{color:var(--mute)}.small{font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px}
.banner{background:var(--info-bg);color:var(--info);border-radius:10px;padding:12px 16px;margin:16px 0;font-size:15px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:13px}
.scroll{overflow-x:auto;border:1px solid var(--line);border-radius:12px;background:var(--card)}
.scroll table td:first-child,.scroll table th:first-child{padding-left:16px}
.badge{display:inline-block;padding:2px 9px;border-radius:10px;font-size:12px;font-weight:600;max-width:15em}
.b-high{background:var(--high-bg);color:var(--high)}.b-medium{background:var(--med-bg);color:var(--med)}
.b-low{background:var(--low-bg);color:var(--low)}.b-info{background:var(--info-bg);color:var(--info)}
.b-ok{background:var(--ok-bg);color:var(--ok)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin:20px 0}
.stat{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px}
.stat b{display:block;font-size:26px;letter-spacing:-.02em}.stat span{color:var(--mute);font-size:13px}
ul.flat{list-style:none;margin:0;padding:0}ul.flat li{padding:10px 0;border-bottom:1px solid var(--line)}
ul.flat li:last-child{border-bottom:0}
details{margin:12px 0}summary{cursor:pointer;font-weight:600;padding:8px 0}
code,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px;word-break:break-all}
.btn{display:inline-block;background:var(--accent);color:#fff;border:0;border-radius:10px;padding:12px 20px;
font:600 16px system-ui;cursor:pointer;text-decoration:none}
.btn.ghost{background:transparent;color:var(--accent);border:1px solid var(--line)}
.btn[disabled]{opacity:.6;cursor:wait}
.drop{border:2px dashed var(--line);border-radius:14px;padding:40px 20px;text-align:center;background:var(--card)}
.drop.over{border-color:var(--accent);background:var(--info-bg)}
.drop input{margin-top:12px}.err{background:var(--high-bg);color:var(--high);border-radius:10px;padding:12px 16px;margin:16px 0}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin:16px 0}
footer{margin-top:40px;color:var(--mute);font-size:13px}
@media print{body{background:#fff;color:#000}.actions,.noprint{display:none}.card,.scroll,.stat{border-color:#bbb}
details[open] summary{display:none}}
"""

UPLOAD_JS = """
const f=document.getElementById('f'),d=document.getElementById('drop'),b=document.getElementById('go'),
m=document.getElementById('msg');
function pick(){if(f.files.length){m.textContent=f.files[0].name+' ('+(f.files[0].size/1048576).toFixed(1)+' MB)';b.disabled=false}}
f.addEventListener('change',pick);
['dragenter','dragover'].forEach(e=>d.addEventListener(e,x=>{x.preventDefault();d.classList.add('over')}));
['dragleave','drop'].forEach(e=>d.addEventListener(e,x=>{x.preventDefault();d.classList.remove('over')}));
d.addEventListener('drop',x=>{f.files=x.dataTransfer.files;pick()});
document.getElementById('form').addEventListener('submit',()=>{b.disabled=true;b.textContent='Scanning... this can take up to a minute'});
"""


def _page(title, body, script="", standalone=False):
    return ("<!doctype html><html lang=en><head><meta charset=utf-8>"
            "<meta name=viewport content='width=device-width,initial-scale=1'>"
            f"<title>{_e(title)}</title><style>{CSS}</style></head><body><div class=wrap>"
            "<header class=top>" + ("<span class=brand>Audit<span>APK</span></span>" if standalone else
            "<a class=brand href='/'>Audit<span>APK</span></a>") +
            "<span class='mute small noprint'>Draft Data Safety scanner</span></header>"
            f"{body}<footer>AuditAPK output is a draft for human review. It is not a compliance "
            "certificate and cannot see what your servers collect.</footer></div>"
            f"{('<script>' + script + '</script>') if script else ''}</body></html>")


def upload_page(error=None, max_mb=100):
    err = f"<div class=err role=alert>{_e(error)}</div>" if error else ""
    body = f"""
<h1>Check your APK before you release it</h1>
<p class=mute>Upload an Android APK and get the SDKs inside it, the permissions it asks for, and a draft
Google Play Data safety sheet with the evidence behind every line.</p>{err}
<form id=form method=post action=/scan enctype=multipart/form-data>
<div class=drop id=drop><p><b>Drop an .apk, .xapk or .aab file here</b> or choose one</p>
<input id=f type=file name=file accept=.apk,.xapk,.apks,.aab required>
<p class='mute small' id=msg>Up to {int(max_mb)} MB. For .xapk or .apks bundles the base app is scanned. An .aab is scanned as a whole.</p></div>
<details class=card style='margin:16px 0'><summary>Optional: compare with what you declared on Google Play</summary>
<p class='mute small'>On your app's Play Store page open <b>Data safety</b>, tap <b>See details</b>, select all the text and
paste it here. AuditAPK lists where the scan and your declaration differ. The text is only read, never stored or shown.</p>
<textarea name=declared rows=8 maxlength=20000 style='width:100%;font:14px ui-monospace,Consolas,monospace;
background:var(--bg);color:var(--ink);border:1px solid var(--line);border-radius:8px;padding:10px'
placeholder='Paste the Data safety text here (optional)'></textarea></details>
<div class=actions><button class=btn id=go type=submit disabled>Scan APK</button></div></form>
<p class='mute small'>The uploaded file is deleted as soon as the scan finishes. Only the report is kept, in memory,
until you stop the server.</p>"""
    return _page("AuditAPK", body, UPLOAD_JS)


def error_page(message):
    return upload_page(error=message)


SHORT = {"high": "Likely collected", "medium": "Possible", "low": "Permission only"}


def _badge(level, text=None):
    return f"<span class='badge b-{_e(level)}'>{_e(text or level.upper())}</span>"


def _table(headers, rows):
    head = "".join(f"<th>{_e(h)}</th>" for h in headers)
    body = "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in rows)
    return f"<div class=scroll><table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table></div>"


def _chips(items, cls):
    return " ".join(f"<span class='badge b-{cls}'>{_e(i)}</span>" for i in items) or "<span class=mute>none</span>"


def _comparison(c):
    if not c:
        return ""
    if c.get("unreadable"):
        return ("<h2>Compared with your Play declaration</h2><div class=card><p>AuditAPK could not read any "
                "Data safety data types in the text you pasted. Copy everything under <b>Data safety &gt; See "
                "details</b> on your Play Store page and try again.</p></div>")
    rows = []
    if c["declared_none"]:
        rows.append("<p><b>Declared on Play:</b> no data collected or shared.</p>")
    else:
        rows.append(f"<p><b>Declared as collected:</b> {_chips(c['declared_collected'], 'low')}<br>"
                    f"<b>Declared as shared:</b> {_chips(c['declared_shared'], 'low')}</p>")
    def block(title, items, cls, note=""):
        if not items:
            return ""
        lis = "".join(f"<li><b>{_e(i['type'] if isinstance(i, dict) else i)}</b>"
                      + (f" <span class='mute small'>from {_e('; '.join(i['evidence']))}</span>"
                         if isinstance(i, dict) and i.get("evidence") else "") + "</li>" for i in items)
        return f"<h3>{_badge(cls, title)}</h3>" + (f"<p class='mute small'>{_e(note)}</p>" if note else "") + \
               f"<ul class=flat>{lis}</ul>"
    rows.append(block("Found by the scan, not declared", c["likely_not_declared"], "high",
                      "SDKs in the app state that they collect these automatically."))
    rows.append(block("Possible, not declared", c["possible_not_declared"], "medium",
                      "Depends on how your app uses its SDKs. Check each one."))
    rows.append(block("Declared and found", c["matched"], "ok"))
    rows.append(block("Declared, no evidence in the scan", c["declared_no_evidence"], "info",
                      "Often your own servers, user input, or code the scan cannot see. Not an error."))
    rows.append(block("Only a permission, not declared", c["capability_not_declared"], "low",
                      "The app can access this, which is not evidence of collection."))
    if c["notes"]:
        rows.append("<h3>Read this too</h3><ul class=flat>" + "".join(f"<li>{_e(n)}</li>" for n in c["notes"]) + "</ul>")
    return (f"<h2>Compared with your Play declaration</h2><div class=card><p><b>{_e(c['headline'])}</b></p>"
            + "".join(rows) + "<p class='mute small'>This is a list of differences to review. The Play page is "
            "the developer's own statement and this scan is a draft; either can be incomplete.</p></div>")


def _summary(r):
    ds = r["data_safety"]
    likely = [d["type"] for d in ds["detected"] if d["level"] == "high"]
    possible = [d["type"] for d in ds["detected"] if d["level"] == "medium"]
    attn = [x for x in r["risks"] if x["level"] in ("high", "medium")]
    parts = []
    if likely:
        parts.append(f"<li><b>{len(likely)} data type(s) likely collected:</b> {_chips(likely, 'high')}</li>")
    if possible:
        parts.append(f"<li><b>{len(possible)} possible:</b> {_chips(possible, 'medium')}</li>")
    if not likely and not possible:
        parts.append("<li>No data types detected from SDKs or API calls."
                     + (" This build is minified, so that does not mean none are collected." if r["minified"]["is_minified"] else "")
                     + "</li>")
    if attn:
        parts.append(f"<li><b>{len(attn)} of {len(r['risks'])} risk flag(s) to look at first:</b><ul class=flat>" + "".join(
            f"<li>{_badge(x['level'])} {_e(x['text'][:160] + ('...' if len(x['text']) > 160 else ''))}</li>"
            for x in attn[:3]) + "</ul></li>")
    return "<div class=card><ul class=flat>" + "".join(parts) + "</ul></div>"


def report_page(rid, r, standalone=False):
    ds = r["data_safety"]
    name = _e(r["package"] or "unknown app")
    stats = [("Risk flags", len(r["risks"])),
             ("SDKs found", len(r["sdks_matched"])),
             ("Data types detected", len(ds["detected"])),
             ("Permissions", len(r["permissions"]))]
    stat_html = "".join(f"<div class=stat><b>{n}</b><span>{_e(label)}</span></div>" for label, n in stats)

    risks = ("<ul class=flat>" + "".join(
        f"<li>{_badge(x['level'])} {_e(x['text'])}</li>" for x in r["risks"]) + "</ul>"
    ) if r["risks"] else "<p class=mute>No risk flags.</p>"

    sdk_rows = []
    for m in r["sdks_matched"]:
        e = m["entry"]
        src = (f"<a href='{_e(e['source_url'], quote=True)}' rel='noopener noreferrer' target=_blank>vendor page</a>"
               f"<br><span class='mute small'>read {_e(e['last_verified'])}</span>") if e.get("source_url") else "-"
        status = _badge("ok", "Verified") if m["status"] == "verified" else _badge("medium", "Not verified")
        sdk_rows.append([f"<b>{_e(m['name'])}</b>", status,
                         "<br>".join(f"<code>{_e(p)}</code>" for p in m["matched_packages"][:3]), src])
    for p in r["sdks_possible"]:
        sdk_rows.append([f"<b>{_e(p['name'])}</b>", _badge("info", "Possible"),
                         "<br>".join(f"<code>{_e(x)}</code>" for x in p["matched_packages"][:2]), "-"])
    mini = r["minified"]["is_minified"]
    sdks = _table(["SDK", "Status", "Found in", "Source"], sdk_rows) if sdk_rows else \
        ("<p class=mute>None recognised from AuditAPK's knowledge base." +
         (" <b>This build is minified, so detection is limited.</b>" if mini else "") + "</p>")
    if r["other_libraries"]:
        sdks += ("<details open><summary>Other libraries detected (" + str(len(r["other_libraries"])) +
                 ") - not in the knowledge base, not checked</summary><ul class=flat>" + "".join(
                     f"<li><code>{_e(o['root'])}</code> <span class=mute>({int(o['packages'])} packages)</span></li>"
                     for o in r["other_libraries"][:15]) + "</ul></details>")

    ds_rows = []
    for row in ds["detected"]:
        lvl = row["level"]
        ev = "<br>".join(
            f"{_e(x['source'])}" + (f" <span class='mute'>({_e(x['condition'])})</span>" if x["condition"] else "")
            for x in row["evidence"][:4])
        ds_rows.append([_e(row["category"]), f"<b>{_e(row['type'])}</b>", _badge(lvl, SHORT[lvl]),
                        _e(", ".join(row["suggested_purposes"]) or "-"), ev])
    draft = _table(["Category", "Data type", "Status", "Suggested purposes", "Evidence"], ds_rows) if ds_rows \
        else "<p class=mute>Nothing detected.</p>"

    decide = ""
    if ds["needs_your_decision"]:
        decide = ("<h3>Needs your decision</h3><p class='mute small'>The vendor does not say which Play data type "
                  "this is, so you decide.</p><ul class=flat>" + "".join(
                      f"<li><b>{_e(u['sdk'])}</b>: {_e(u['detail'])} <span class=mute>({_e(u['condition'])})</span></li>"
                      for u in ds["needs_your_decision"]) + "</ul>")
    review = ""
    if ds["needs_review"]:
        review = "<h3>Needs review</h3><ul class=flat>" + "".join(
            f"<li><b>{_e(n['sdk'])}</b>: {_e(n['text'])}</li>" for n in ds["needs_review"]) + "</ul>"

    not_det = (f"<details><summary>{len(ds['not_detected'])} data types with no evidence</summary>"
               f"<p class='mute small'>{_e(ds['not_detected_note'])}</p><p class=small>"
               + _e(", ".join(ds["not_detected"])) + "</p></details>")

    perms = "".join(f"<li><code>{_e(p)}</code></li>" for p in r["permissions"]) or "<li class=mute>None</li>"
    libs = "".join(f"<tr><td><code>{_e(p['prefix'])}</code></td><td>{int(p['classes'])}</td></tr>"
                   for p in r["dex"]["library_prefixes"][:25])
    calls = _table(["API", "Data type", "Called by", "Confidence"],
                   [[_e(c["rule"]), _e(c["data_type"]), _e(c["called_by"]), _e(c["confidence"])]
                    for c in r["dex"]["sensitive_calls"]]) if r["dex"]["sensitive_calls"] else \
        "<p class=mute>None.</p>"
    urls = "".join(f"<li><code>{_e(u)}</code></li>" for u in r["network"]["urls_found"][:40]) or \
        "<li class=mute>None</li>"
    tech = f"""<h2>Technical details</h2>
<details><summary>Permissions ({len(r['permissions'])})</summary><ul class=flat>{perms}</ul></details>
<details><summary>Sensitive API references ({len(r['dex']['sensitive_calls'])})</summary>
<p class='mute small'>"framework library only" means androidx or Kotlin code mentions the API; the app does not use it.</p>{calls}</details>
<details><summary>Libraries inside the app (top 25)</summary><div class=scroll><table>
<thead><tr><th>Package prefix</th><th>Classes</th></tr></thead><tbody>{libs}</tbody></table></div></details>
<details><summary>URLs found in the code ({len(r['network']['urls_found'])})</summary><ul class=flat>{urls}</ul></details>"""

    actions = "" if standalone else (
        f"<div class=actions><a class=btn href='/report/{_e(rid)}.html' download>Download shareable page</a>"
        f"<a class='btn ghost' href='/report/{_e(rid)}.json' download>JSON</a>"
        f"<a class='btn ghost' href='/report/{_e(rid)}.md' download>Markdown</a>"
        "<a class='btn ghost' href='/'>Scan another APK</a></div>")
    body = f"""
<h1>{name}</h1>
<p class=mute>Version {_e(r['version_name'] or '?')} &middot; target SDK {_e(r['target_sdk'] or '?')}
&middot; minimum SDK {_e(r['min_sdk'] or '?')}</p>
<div class=banner>{_e(ds['disclaimer'])}</div>
{actions}
<h2>Summary</h2>{_summary(r)}
{_comparison(r.get('comparison'))}
<div class=stats>{stat_html}</div>
<h2>Risk flags</h2><div class=card>{risks}</div>
<h2>SDKs found</h2>{sdks}
<h2>Draft Data safety sheet</h2>{draft}
<p class='mute small' style='margin-top:8px'><b>Likely collected</b>: an SDK states it collects this automatically.
<b>Possible</b>: depends on how your app uses the SDK. <b>Permission only</b>: the app can access it, which is not
evidence of collection.</p>{decide}{review}
<p class=small style='margin-top:16px'><b>Encrypted in transit:</b> {_e(ds['encryption_in_transit'])}</p>
{not_det}
<p class='mute small'>{_e(ds['purposes_note'])}</p>{tech}"""
    return _page(f"{r['package'] or 'Report'} - AuditAPK", body, standalone=standalone)
