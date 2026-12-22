"""Run every source that can answer an indicator, then combine the findings into one verdict."""
from .sources import SOURCES, SourceError

MALICIOUS, SUSPICIOUS = 70, 30

ACTIONS = {
    "malicious": "Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2.",
    "suspicious": "Search SIEM for related activity, check with the user/asset owner, watch it; escalate if it repeats.",
    "clean": "No detections. Close as benign if the alert context agrees; reputation can change, so note the date.",
    "unknown": "No source has data. Judge from the alert context; sandbox the file or URL if there is doubt.",
    "internal": "Internal address: no public intel. Investigate the host itself (EDR, asset inventory, logs).",
}


def verdict(findings):
    """Strongest signal wins: one confident source is enough to call an indicator malicious."""
    scores = [f["score"] for f in findings if f["score"] is not None]
    if not scores:
        return "unknown", None
    top = max(scores)
    if top >= MALICIOUS:
        return "malicious", top
    if top >= SUSPICIOUS:
        return "suspicious", top
    return "clean", top


def enrich(iocs, keys, http, only=None):
    """keys: {env var name: key}. Returns one result per IOC, plus the sources that were skipped and why."""
    results, skipped = [], {}
    for name, (_, env, _) in SOURCES.items():
        if only and name not in only:
            skipped[name] = "not selected"
        elif not keys.get(env):
            skipped[name] = f"no key (set {env})"

    for ioc in iocs:
        res = {**ioc, "findings": [], "errors": []}
        if ioc["type"] == "email":
            res["verdict"], res["score"] = "unknown", None
            res["action"] = "Email addresses are not looked up; check the sender domain and the message headers."
            results.append(res)
            continue
        if ioc.get("scope", "public") != "public":
            res["verdict"], res["score"], res["action"] = "internal", None, ACTIONS["internal"]
            results.append(res)
            continue
        for name, (lookup, env, types) in SOURCES.items():
            if name in skipped or ioc["type"] not in types:
                continue
            try:
                res["findings"].append(lookup(ioc, keys[env], http))
            except SourceError as e:  # one source failing must not lose the others' answers
                res["errors"].append(f"{name}: {e}")
        res["verdict"], res["score"] = verdict(res["findings"])
        res["action"] = ACTIONS[res["verdict"]]
        results.append(res)
    return results, skipped
