# Data Safety Scanner

Scan your APK or AAB before release and get a draft Google Play Data Safety form, an SDK inventory and a list of risky changes.

**The output is a draft for human review, not a compliance certificate.** The Data Safety form is the developer's own declaration, and a static scan cannot see what a server collects.

## Status

Phase 2: scanner plus SDK knowledge base and draft Data Safety report (see scanner/README.md). The local upload website is in api/ (see api/README.md).

## Layout

- `scanner/`: core Python package (Phases 1-2)
- `api/`: local upload website (`python api/server.py`), later the hosted API (Phase 3)
- `web/`: Next.js app (Phases 4-5)
- `sample-app/`: Android Studio project used as ground truth
- `docs/`: terms draft, outreach, feedback log
