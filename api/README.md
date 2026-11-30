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
