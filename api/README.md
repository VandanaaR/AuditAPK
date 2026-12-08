# AuditAPK website (local)

Upload an APK in your browser and read the report on a page. Standard library only: nothing to install
beyond Python 3.9+.

```bash
# from the repo root (the folder that contains api/ and scanner/)
python api/server.py            # then open http://127.0.0.1:8000
python api/server.py 9000       # use another port
```

- Binds to 127.0.0.1, so only your own computer can open it.
- The uploaded APK is saved to a private temp folder, scanned, and deleted straight away, even when the scan fails.
- Reports live in memory (last 50) and disappear when you stop the server. Use Download JSON / Markdown to keep one.
- Upload limit is 100 MB. Change it with `AUDITAPK_MAX_MB` (for example `$env:AUDITAPK_MAX_MB=200` in PowerShell).
- APK text is untrusted, so every value is HTML-escaped and the report page sends a Content-Security-Policy
  that blocks scripts.

## Test

```bash
pip install pytest
# put app-debug.apk and bubble.apk in scanner/tests/fixtures/ first (tests skip without them)
python -m pytest api/tests -q
```

## Not built yet

Login, payments, a database, AAB support, and hosting for other people. This server is for you and your testers
on your own computer. Do not expose it to the internet as it is.

## Compare with your Play declaration (optional)

On the home page, open "Optional: compare with what you declared on Google Play" and paste the text from your
app's Play Store page (Data safety > See details). The report then lists where the scan and the declaration differ:
found but not declared, possible but not declared, declared and found, and declared with no evidence in the scan.
The pasted text is only read: lines that are exactly one of Play's data type names are kept, and nothing else is
stored or shown. The result is a list of differences to review, not a verdict.

## Shareable page

On a report, "Download shareable page" saves one self-contained HTML file (no scripts, no links back to this
server) that you can email or open on any computer.

## Accepted files

`.apk`, `.xapk`, `.apks` (the base app is extracted; split files are ignored) and `.aab`.
Uploads are deleted as soon as the scan ends, even on errors.
