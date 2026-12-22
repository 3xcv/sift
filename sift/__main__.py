"""Sift command line: python -m sift {enrich,extract,demo}"""
import argparse
import os
import sys
from pathlib import Path

from . import __version__, demo, report
from .enrich import enrich
from .extract import defang, extract
from .sources import SOURCES, Http

CACHE = os.path.join(os.path.expanduser("~"), ".sift-cache.json")


def read_input(args):
    parts = list(args.iocs)
    if args.file:
        parts.append(Path(args.file).read_text(encoding="utf-8", errors="replace"))
    if not parts and not sys.stdin.isatty():
        parts.append(sys.stdin.read())
    if not parts:
        sys.exit("sift: give indicators, -f FILE, or pipe text in (see --help)")
    return "\n".join(parts)


def emit(text, out):
    if out:
        Path(out).write_text(text + "\n", encoding="utf-8")
        print(f"wrote {out}", file=sys.stderr)
    else:
        print(text)


def show(results, skipped, fmt, out):
    if fmt == "md":
        emit(report.markdown(results, skipped), out)
    elif fmt == "json":
        emit(report.to_json(results, skipped), out)
    else:
        color = sys.stdout.isatty() and not out and not os.environ.get("NO_COLOR")
        if color and os.name == "nt":
            os.system("")  # turns on ANSI colour handling in the Windows console
        emit(report.table(results, color), out)
        print(f"\n{report.counts(results)}", file=sys.stderr)
        for name, why in skipped.items():
            print(f"skipped {name}: {why}", file=sys.stderr)
        for err in dict.fromkeys(e for r in results for e in r["errors"]):  # a bad key fails every lookup: say it once
            print(f"lookup failed: {err}", file=sys.stderr)
    return 2 if any(r["verdict"] == "malicious" for r in results) else 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="sift", description="Extract IOCs from alert text and enrich them with "
                                "threat intel (AbuseIPDB, VirusTotal, URLhaus, ThreatFox, MalwareBazaar).")
    p.add_argument("--version", action="version", version=f"sift {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def io_args(sp):
        sp.add_argument("iocs", nargs="*", help="indicators or text (defanged is fine: hxxp, [.])")
        sp.add_argument("-f", "--file", help="read text from a file (alert, email, log); '-' is not needed for stdin")

    e = sub.add_parser("enrich", help="look indicators up and give each a verdict")
    io_args(e)
    e.add_argument("--format", choices=["table", "md", "json"], default="table")
    e.add_argument("-o", "--out", help="write the output to a file instead of the screen")
    e.add_argument("--sources", help="comma list to use only some: " + ",".join(SOURCES))
    e.add_argument("--no-cache", action="store_true", help="ignore and don't write the 24 h answer cache")

    x = sub.add_parser("extract", help="only list the indicators found, no lookups")
    io_args(x)
    x.add_argument("--defang", action="store_true", help="print them defanged, safe to paste")

    d = sub.add_parser("demo", help="offline run on a sample alert with simulated API answers (no keys needed)")
    d.add_argument("--out", default="output", help="folder for the demo report (default: output)")

    args = p.parse_args(argv)

    if args.cmd == "extract":
        for i in extract(read_input(args)):
            scope = "" if i["scope"] == "public" else f"  ({i['scope']})"
            print(f"{i['type']:<7} {defang(i['value']) if args.defang else i['value']}{scope}")
        return 0

    if args.cmd == "demo":
        out = Path(args.out)
        out.mkdir(parents=True, exist_ok=True)
        (out / "demo-alert.txt").write_text(demo.ALERT, encoding="utf-8")
        print(demo.ALERT)
        results, skipped = enrich(extract(demo.ALERT), demo.KEYS, demo.DemoHttp())
        (out / "report.md").write_text(report.markdown(results, skipped, "IOC enrichment: FIN-WS-0142 EDR alert"
                                                       " (demo)"), encoding="utf-8")
        (out / "results.json").write_text(report.to_json(results, skipped), encoding="utf-8")
        show(results, skipped, "table", None)
        print(f"\nDemo data is simulated. Report: {out / 'report.md'}  JSON: {out / 'results.json'}", file=sys.stderr)
        return 0

    only = set(args.sources.split(",")) if args.sources else None
    if only and only - SOURCES.keys():
        sys.exit(f"sift: unknown source(s): {', '.join(sorted(only - SOURCES.keys()))}")
    keys = {env: os.environ.get(env, "").strip() for _, env, _ in SOURCES.values()}
    iocs = extract(read_input(args))
    if not iocs:
        print("no indicators found", file=sys.stderr)
        return 0
    http = Http(None if args.no_cache else CACHE)
    try:
        results, skipped = enrich(iocs, keys, http, only)
    finally:
        http.save()  # keep answers already paid for, even if the run is interrupted
    if len(skipped) == len(SOURCES):
        print("no API keys set: every lookup was skipped. See README 'API keys'.", file=sys.stderr)
    return show(results, skipped, args.format, args.out)


if __name__ == "__main__":
    sys.exit(main())
