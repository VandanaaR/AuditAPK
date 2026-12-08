# dscan: AuditAPK scanner

Reads an Android APK or AAB and reports facts: permissions, components, library prefixes,
sensitive API calls (with the class that calls each one), network settings and URLs.
Standard library only, so there is nothing to pip install.

## Run

```bash
cd scanner
python3 -m dscan path/to/app.apk --out report.json
```

Or install the `dscan` command: `pip install -e .` then `dscan app.apk`.

## Draft Data Safety report (Phase 2)

```bash
python3 -m dscan app.apk --out report.json --md report.md
```

`report.md` has risk flags, the SDKs found, a draft Data safety table with evidence, and the
items that need your decision. It is a DRAFT for human review, never a compliance certificate.

- `data/sdk_kb.json`: SDK knowledge base. Every verified entry cites an official vendor page and
  the date it was read. `status: unverified` SDKs are listed but make no claims about data.
- `data/permission_map.json`: permission to Play data type (capability only, low confidence).
- `data/play_taxonomy.json`: the Play data types and purposes, from Google's Data safety help page.
- Play types in the knowledge base are AuditAPK's interpretation: the vendor pages do not assign them.
  `null` means "no clear Play type, you decide".
- Re-verify knowledge-base entries every quarter, and add one entry at a time with a source.

## What the report can and cannot see

- **Minified builds** (R8/ProGuard) rename classes to `a`, `b`, `i.z`. AuditAPK flags this and says that
  "no SDKs found" does not mean none exist. Scan a debug or unminified build for a fuller list.
- **API calls from obfuscated classes** go to "Needs review", because it cannot tell your code from a library.
- **API calls without the permission they need** (for example location without a location permission) are not counted.
- **WebView apps** are flagged: the websites they open collect data that a static scan cannot see.
- **Other libraries** not in the knowledge base are listed by name but not checked.
- `dscan.analyze.analyze(json)` re-runs the conclusions on an old report JSON, no APK needed.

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

## Input formats

- `.apk`: scanned directly.
- `.aab` (App Bundle): scanned as a whole. The protobuf manifest of every module is read, with dex files
  and native libraries from each module. Tested on a synthetic bundle; send a real one if it fails.
- `.xapk` / `.apks`: the website extracts the base app and ignores `config.*` split files.

## Compare with a Play declaration

`dscan.compare.parse_play_text(text)` reads the pasted text of a Play "Data safety" page (only lines that
exactly match Google's data type names) and `dscan.compare.compare(result, parsed)` lists what was found but
not declared, possible but not declared, declared and found, and declared with no evidence. It is a list of
differences to review, not a verdict.

## Verified SDKs

Google and Firebase (Analytics, Crashlytics, Auth, Firestore, Messaging, Remote Config, Performance,
Realtime Database, Storage, Installations, App Check, AdMob), plus Unity Ads, AppsFlyer and ironSource,
each from the vendor's own Play disclosure page. AppLovin and Meta Audience Network publish no Play
mapping, so they and about 30 other ad SDKs are only named in an "unverified" risk flag.

## Risk flags

Cleartext traffic, debuggable build, minified build, backup, WebView, ad SDKs without verified data,
SMS and call log permissions, QUERY_ALL_PACKAGES, All files access, background location, VPN service,
accessibility service and native code. Flag text is taken from Google's policy page and never says an
app "violates" or "will be rejected". Health Connect permissions map to Health info or Fitness info as
"permission only".

## Known limits

- Static analysis only: data collected by your own servers, typed by users or loaded at run time is invisible.
- Minified builds hide SDKs. Native code, reflection and obfuscated callers are not analysed.
- SDK versions cannot be read, and vendor pages change. Entries record the date they were read.
- A Play comparison depends on the text pasted in; "found, not declared" means check it, not "wrong".
- Checked against real Play pages for 4 apps so far.
