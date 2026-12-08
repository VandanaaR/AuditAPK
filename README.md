# Data Safety Scanner

Scan your APK or AAB before release and get a draft Google Play Data Safety form, an SDK inventory and a list of risky changes.

**The output is a draft for human review, not a compliance certificate.** The Data Safety form is the developer's own declaration, and a static scan cannot see what a server collects.

## Status

Free tier complete (local use):

- Scanner for `.apk`, `.xapk`, `.apks` (base app) and `.aab`, standard library only (`scanner/`).
- Draft Data safety sheet with the evidence for every line, SDK inventory, risk flags and sensitive-permission flags.
- Compare the draft with the text of a real Play Data safety page (paste it in).
- Local upload website with a summary, a shareable one-file report, and JSON and Markdown downloads (`api/`).

Not built yet: login, payments, hosting, saved reports, AI wording (the paid product).

## Layout

- `scanner/`: core Python package (Phases 1-2)
- `api/`: local upload website (`python api/server.py`), later the hosted API
- `web/`: Next.js app (Phases 4-5)
- `sample-app/`: Android Studio project used as ground truth
- `docs/`: terms draft, outreach, feedback log
