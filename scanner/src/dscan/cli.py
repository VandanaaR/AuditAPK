"""Command line: python -m dscan app.apk --out report.json"""
import argparse
import json
import sys

from .scan import ScanError, run_scan


def main(argv=None):
    ap = argparse.ArgumentParser(prog="dscan", description="Scan an Android APK.")
    ap.add_argument("path", help="path to an .apk or .aab file")
    ap.add_argument("--out", default="report.json", help="where to write the JSON (default report.json)")
    ap.add_argument("--md", help="also write a Markdown report to this path")
    args = ap.parse_args(argv)
    import os
    if not os.path.isfile(args.path):
        print(f"error: file not found: {args.path}\nCheck the path. For an .aab, build it first "
              "(Android Studio: Build > Build Bundle(s) / APK(s), or gradlew bundleDebug).", file=sys.stderr)
        return 2
    try:
        result = run_scan(args.path)
    except ScanError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=2)
    if args.md:
        from .report.markdown import render
        with open(args.md, "w", encoding="utf-8") as f:
            f.write(render(result))
    d = result["dex"]
    print(f"{result['package']} {result['version_name']}: "
          f"{len(result['permissions'])} permissions, {d['class_count']} classes, "
          f"{len([c for c in d['sensitive_calls'] if c.get('called_by') != 'framework library only'])} sensitive API groups -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
