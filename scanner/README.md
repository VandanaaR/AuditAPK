# dscan: AuditAPK scanner (Phase 1)

Reads an Android APK and reports facts: permissions, components, library prefixes,
sensitive API calls (with the class that calls each one), network settings and URLs.
Standard library only, so there is nothing to pip install.

## Run

```bash
cd scanner
python3 -m dscan path/to/app.apk --out report.json
```

Or install the `dscan` command: `pip install -e .` then `dscan app.apk`.

## Test

```bash
pip install pytest
cp /path/to/some.apk tests/fixtures/bubble.apk     # F-Droid app org.codeberg.scovillo.bubble 1.4
python3 -m pytest -q
```

Fixture tests skip when the APK is missing. Never commit APKs (`.gitignore` blocks them).

## How to read the output

- `dex.sensitive_calls[].called_by` says who calls the API:
  `app`, `third-party library`, `app and library`, or `framework library only`.
  A `framework library only` hit (androidx, Kotlin) is noise: the app does not use it.
- `dex.library_prefixes` is the first three package segments of every class that is not
  the app's own, with class counts. This is the input for Phase 2 SDK matching.

## Known limits

- APK only. AAB support needs bundletool (Phase 1 later).
- Minified (R8/ProGuard) release builds rename SDK classes, so some SDKs will be missed.
  Scan both a debug and a release build of the same app.
- Calls made through reflection or from native code are not seen.
- A permission or an API call shows capability, not proof that data leaves the device.
