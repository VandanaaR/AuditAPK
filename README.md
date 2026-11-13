# Data Safety Scanner

Scan your APK or AAB before release and get a draft Google Play Data Safety form, an SDK inventory and a list of risky changes.

**The output is a draft for human review, not a compliance certificate.** The Data Safety form is the developer's own declaration, and a static scan cannot see what a server collects.

## Status

Phase 1: command-line scanner works on APKs (see scanner/README.md). Phase 2 (SDK knowledge base, Data Safety draft) is next.

## Layout

- `scanner/`: core Python package (Phases 1-2)
- `api/`: FastAPI wrapper (Phase 3)
- `web/`: Next.js app (Phases 4-5)
- `sample-app/`: Android Studio project used as ground truth
- `docs/`: terms draft, outreach, feedback log
