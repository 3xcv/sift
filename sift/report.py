"""Terminal table, Markdown ticket note and JSON. Every indicator is defanged in all outputs."""
import json
from datetime import datetime, timezone

from .extract import defang

RANK = {"malicious": 0, "suspicious": 1, "unknown": 2, "clean": 3, "internal": 4}
COLOR = {"malicious": "\033[91m", "suspicious": "\033[93m", "clean": "\033[92m", "unknown": "\033[37m",
         "internal": "\033[36m"}


def _sorted(results):
    return sorted(results, key=lambda r: (RANK[r["verdict"]], -(r["score"] or 0)))


def table(results, color=False):
    lines = [f"{'VERDICT':<11} {'SCORE':>5}  {'TYPE':<7} {'INDICATOR':<66} SOURCES"]
    for r in _sorted(results):
        hits = ", ".join(f"{f['source']} {f['score']}" for f in r["findings"] if f["score"])
        v = f"{r['verdict'].upper():<11}"
        if color:
            v = COLOR[r["verdict"]] + v + "\033[0m"
        score = "-" if r["score"] is None else str(r["score"])
        lines.append(f"{v} {score:>5}  {r['type']:<7} {defang(r['value'])[:66]:<66} {hits}")
    return "\n".join(lines)


def counts(results):
    c = {}
    for r in results:
        c[r["verdict"]] = c.get(r["verdict"], 0) + 1
    return ", ".join(f"{c[v]} {v}" for v in RANK if v in c)


def markdown(results, skipped, title="IOC enrichment"):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [f"# {title}", "", f"Generated {now} by Sift. Indicators are defanged: nothing below is clickable.", "",
           f"**Summary:** {len(results)} indicators: {counts(results)}.", "",
           "| Verdict | Score | Type | Indicator | Action |", "|---|---|---|---|---|"]
    for r in _sorted(results):
        score = "-" if r["score"] is None else r["score"]
        out.append(f"| **{r['verdict']}** | {score} | {r['type']} | `{defang(r['value'])}` | {r['action']} |")
    out += ["", "## Details", ""]
    for r in _sorted(results):
        out.append(f"### `{defang(r['value'])}` ({r['type']}): {r['verdict']}")
        out.append("")
        for f in r["findings"]:
            s = "no data" if f["score"] is None else f"score {f['score']}"
            link = f" ([source]({f['link']}))" if f["link"] else ""
            out.append(f"- **{f['source']}** ({s}): {f['summary']}{link}")
        for e in r["errors"]:
            out.append(f"- lookup failed: {e}")
        if not r["findings"] and not r["errors"]:
            out.append("- no lookups run")
        out.append("")
    if skipped:
        out += ["## Sources not used", ""] + [f"- {n}: {why}" for n, why in skipped.items()] + [""]
    out += ["## How the verdict is decided", "",
            "Each source gives a 0-100 malice score, or no data. The verdict uses the highest score: 70 or more is "
            "malicious, 30-69 suspicious, below 30 clean. If no source has data, the verdict is unknown: "
            "absence from a feed is not proof that something is safe.", ""]
    return "\n".join(out)


def to_json(results, skipped):
    return json.dumps({"generated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                       "results": [{**r, "defanged": defang(r["value"])} for r in results],
                       "skipped_sources": skipped}, indent=2)
