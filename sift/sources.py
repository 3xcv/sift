"""Threat-intel sources. Each one turns a raw API answer into a finding with a 0-100 malice score.

A finding's score is None when the source has no data on the indicator. "Not in URLhaus" is not the same as
"clean", so absence never lowers a verdict.
"""
import base64
import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

UA = "sift-ioc-enrichment/1.0 (+https://github.com/3xcv/sift)"


class SourceError(Exception):
    pass


class Http:
    """urllib client with a JSON file cache, so repeat lookups don't burn free-tier API quota."""

    def __init__(self, cache_path=None, ttl_hours=24, timeout=20):
        self.cache_path, self.ttl, self.timeout = cache_path, ttl_hours * 3600, timeout
        self.cache = {}
        self.last_call = {}  # host -> time of last real request, for per-source pacing
        if cache_path and os.path.exists(cache_path):
            try:
                with open(cache_path, encoding="utf-8") as f:
                    self.cache = json.load(f)
            except (OSError, ValueError):
                self.cache = {}  # a corrupt cache is only a cache: start again

    def request(self, method, url, headers=None, data=None, min_interval=0.0):
        key = f"{method} {url} {json.dumps(data, sort_keys=True)}"
        hit = self.cache.get(key)
        if hit and time.time() - hit["at"] < self.ttl:
            return hit["body"]

        host = urllib.parse.urlsplit(url).netloc
        wait = self.last_call.get(host, 0) + min_interval - time.time()
        if wait > 0:
            time.sleep(wait)

        body = None
        hdrs = {"User-Agent": UA, "Accept": "application/json", **(headers or {})}
        if isinstance(data, dict) and hdrs.get("Content-Type") == "application/json":
            body = json.dumps(data).encode()
        elif data is not None:
            body = urllib.parse.urlencode(data).encode()
        req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                text = resp.read(5_000_000).decode("utf-8", "replace")
                status = resp.status
        except urllib.error.HTTPError as e:
            status, text = e.code, e.read(200_000).decode("utf-8", "replace")
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            raise SourceError(f"network error: {getattr(e, 'reason', e)}") from None
        finally:
            self.last_call[host] = time.time()

        if status in (401, 403):
            raise SourceError(f"HTTP {status}: API key missing, wrong or not allowed")
        if status == 429:
            raise SourceError("HTTP 429: rate limit reached, try again later")
        if status == 404:
            parsed = {"_not_found": True}  # VirusTotal answers 404 for indicators it has never seen
        elif status >= 400:
            raise SourceError(f"HTTP {status}: {text[:120]}")
        else:
            try:
                parsed = json.loads(text)
            except ValueError:
                raise SourceError("answer was not JSON") from None

        self.cache[key] = {"at": time.time(), "body": parsed}
        return parsed

    def save(self):
        if self.cache_path:
            tmp = self.cache_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self.cache, f)
            os.replace(tmp, self.cache_path)  # never leave a half-written cache behind


def finding(source, score, summary, link=None, details=None):
    return {"source": source, "score": score, "summary": summary, "link": link, "details": details or {}}


# --------------------------------------------------------------------------------------------- AbuseIPDB
def abuseipdb(ioc, key, http):
    r = http.request("GET", "https://api.abuseipdb.com/api/v2/check?" + urllib.parse.urlencode(
        {"ipAddress": ioc["value"], "maxAgeInDays": 90}), headers={"Key": key})
    return parse_abuseipdb(ioc, r)


def parse_abuseipdb(ioc, r):
    d = r.get("data") or {}
    if "abuseConfidenceScore" not in d:
        raise SourceError("unexpected AbuseIPDB answer")
    score = 0 if d.get("isWhitelisted") else int(d["abuseConfidenceScore"])
    bits = [f"confidence {d['abuseConfidenceScore']}%", f"{d.get('totalReports', 0)} reports in 90 days"]
    if d.get("isTor"):
        bits.append("Tor exit node")
    owner = ", ".join(x for x in (d.get("isp"), d.get("usageType"), d.get("countryCode")) if x)
    if owner:
        bits.append(owner)
    return finding("AbuseIPDB", score, "; ".join(bits), f"https://www.abuseipdb.com/check/{ioc['value']}",
                   {"country": d.get("countryCode"), "isp": d.get("isp"), "last_reported": d.get("lastReportedAt")})


# -------------------------------------------------------------------------------------------- VirusTotal
VT_PATHS = {"ip": "ip_addresses", "domain": "domains", "url": "urls", "md5": "files", "sha1": "files",
            "sha256": "files"}


def vt_id(ioc):
    if ioc["type"] == "url":  # VT's URL identifier is the unpadded url-safe base64 of the URL
        return base64.urlsafe_b64encode(ioc["value"].encode()).decode().rstrip("=")
    return ioc["value"]


def virustotal(ioc, key, http):
    path = VT_PATHS[ioc["type"]]
    # Free API: 4 requests a minute, so pace real calls 15 s apart (cached answers are instant).
    r = http.request("GET", f"https://www.virustotal.com/api/v3/{path}/{vt_id(ioc)}",
                     headers={"x-apikey": key}, min_interval=15.5)
    return parse_virustotal(ioc, r)


def vt_score(malicious, suspicious):
    if malicious >= 10:
        return 95
    if malicious >= 4:
        return 80
    if malicious >= 1:
        return {1: 50, 2: 60, 3: 70}[malicious]
    return 30 if suspicious >= 2 else 0


def parse_virustotal(ioc, r):
    gui = {"ip": "ip-address", "domain": "domain", "url": "url"}.get(ioc["type"], "file")
    # The GUI addresses URLs by the SHA-256 of the URL, not by the API's base64 id.
    page = hashlib.sha256(ioc["value"].encode()).hexdigest() if gui == "url" else ioc["value"]
    link = f"https://www.virustotal.com/gui/{gui}/{page}"
    if r.get("_not_found"):
        return finding("VirusTotal", None, "never seen by VirusTotal", link)
    a = (r.get("data") or {}).get("attributes")
    if a is None:
        raise SourceError("unexpected VirusTotal answer")
    s = a.get("last_analysis_stats") or {}
    mal, sus = int(s.get("malicious", 0)), int(s.get("suspicious", 0))
    total = sum(int(v) for v in s.values() if isinstance(v, int))
    bits = [f"{mal}/{total} engines malicious"]
    if sus:
        bits.append(f"{sus} suspicious")
    name = a.get("meaningful_name") or a.get("as_owner") or a.get("registrar")
    if name:
        bits.append(str(name))
    if a.get("type_description"):
        bits.append(a["type_description"])
    labels = (a.get("popular_threat_classification") or {}).get("suggested_threat_label")
    if labels:
        bits.append(f"label: {labels}")
    return finding("VirusTotal", vt_score(mal, sus), "; ".join(bits), link,
                   {"malicious": mal, "suspicious": sus, "engines": total, "tags": a.get("tags", [])})


# ---------------------------------------------------------------------------- abuse.ch (one free Auth-Key)
def urlhaus(ioc, key, http):
    base = "https://urlhaus-api.abuse.ch/v1/"
    if ioc["type"] == "url":
        r = http.request("POST", base + "url/", headers={"Auth-Key": key}, data={"url": ioc["value"]})
    elif ioc["type"] in ("ip", "domain"):
        r = http.request("POST", base + "host/", headers={"Auth-Key": key}, data={"host": ioc["value"]})
    else:
        field = {"md5": "md5_hash", "sha256": "sha256_hash"}[ioc["type"]]
        r = http.request("POST", base + "payload/", headers={"Auth-Key": key}, data={field: ioc["value"]})
    return parse_urlhaus(ioc, r)


def parse_urlhaus(ioc, r):
    status = r.get("query_status")
    if status in ("no_results", "invalid_url", "invalid_host"):
        return finding("URLhaus", None, "not listed")
    if status != "ok":
        raise SourceError(f"URLhaus: {status}")
    if ioc["type"] == "url":
        online = r.get("url_status") == "online"
        tags = ", ".join(r.get("tags") or [])
        return finding("URLhaus", 90 if online else 70,
                       f"listed as {r.get('threat', 'malware')} ({r.get('url_status', 'unknown')})"
                       + (f"; tags: {tags}" if tags else ""), r.get("urlhaus_reference"),
                       {"status": r.get("url_status"), "tags": r.get("tags") or []})
    if ioc["type"] in ("ip", "domain"):
        urls = r.get("urls") or []
        online = sum(1 for u in urls if u.get("url_status") == "online")
        count = int(r.get("url_count") or len(urls))
        return finding("URLhaus", 85 if online else 65, f"hosted {count} malware URLs ({online} still online)",
                       r.get("urlhaus_reference"), {"url_count": count, "online": online})
    sig = r.get("signature") or "unknown family"
    return finding("URLhaus", 90, f"malware payload: {sig}, {r.get('file_type', '?')}",
                   # Never link urlhaus_download: that URL serves the live malware sample.
                   f"https://urlhaus.abuse.ch/browse.php?search={ioc['value']}", {"signature": sig})


def threatfox(ioc, key, http):
    if ioc["type"] in ("md5", "sha1", "sha256"):
        q = {"query": "search_hash", "hash": ioc["value"]}
    else:
        q = {"query": "search_ioc", "search_term": ioc["value"]}
    r = http.request("POST", "https://threatfox-api.abuse.ch/api/v1/",
                     headers={"Auth-Key": key, "Content-Type": "application/json"}, data=q)
    return parse_threatfox(ioc, r)


def _ip_port_is(row, ip):
    """True when a ThreatFox "ip:port" value is this ip. For IPv6 ("[v6]:port" or "v6:port") a prefix test
    is wrong: 2001:db8::5 is a prefix of 2001:db8::5:1234, a different address."""
    if ":" not in ip:
        return row.startswith(ip + ":")
    if row.startswith("["):
        return row[1:].split("]", 1)[0] == ip
    return row.rsplit(":", 1)[0] == ip


def parse_threatfox(ioc, r):
    status = r.get("query_status")
    if status in ("no_result", "no_results", "illegal_hash", "illegal_search_term"):
        return finding("ThreatFox", None, "not listed")
    if status != "ok" or not isinstance(r.get("data"), list):
        raise SourceError(f"ThreatFox: {status}")
    # ThreatFox stores IPs as "ip:port" and its search is not exact, so keep only true matches.
    v = ioc["value"].lower()
    rows = [d for d in r["data"] if ioc["type"] in ("md5", "sha1", "sha256")
            or str(d.get("ioc", "")).lower() in (v, v.rstrip("/")) or _ip_port_is(str(d.get("ioc", "")).lower(), v)]
    if not rows:
        return finding("ThreatFox", None, "not listed")
    top = max(rows, key=lambda d: int(d.get("confidence_level") or 0))
    conf = int(top.get("confidence_level") or 50)
    family = top.get("malware_printable") or "unknown malware"
    return finding("ThreatFox", max(60, conf),
                   f"{top.get('threat_type_desc') or top.get('threat_type', 'IOC')} for {family}, "
                   f"confidence {conf}%, first seen {str(top.get('first_seen', '?'))[:10]}",
                   f"https://threatfox.abuse.ch/ioc/{top.get('id')}/" if top.get("id") else None,
                   {"malware": family, "tags": top.get("tags") or []})


def malwarebazaar(ioc, key, http):
    r = http.request("POST", "https://mb-api.abuse.ch/api/v1/", headers={"Auth-Key": key},
                     data={"query": "get_info", "hash": ioc["value"]})
    return parse_malwarebazaar(ioc, r)


def parse_malwarebazaar(ioc, r):
    status = r.get("query_status")
    if status in ("hash_not_found", "no_results", "illegal_hash"):
        return finding("MalwareBazaar", None, "not listed")
    if status != "ok" or not r.get("data"):
        raise SourceError(f"MalwareBazaar: {status}")
    d = r["data"][0]
    return finding("MalwareBazaar", 95,
                   f"known malware sample: {d.get('signature') or 'unknown family'}, {d.get('file_type', '?')}, "
                   f"name {d.get('file_name', '?')}, first seen {str(d.get('first_seen', '?'))[:10]}",
                   f"https://bazaar.abuse.ch/sample/{d.get('sha256_hash')}/",
                   {"signature": d.get("signature"), "tags": d.get("tags") or []})


# ------------------------------------------------------------------------------------------- registry
# name -> (lookup function, environment variable holding its key, indicator types it can answer)
SOURCES = {
    "abuseipdb": (abuseipdb, "ABUSEIPDB_API_KEY", {"ip"}),
    "virustotal": (virustotal, "VT_API_KEY", {"ip", "domain", "url", "md5", "sha1", "sha256"}),
    "urlhaus": (urlhaus, "ABUSECH_AUTH_KEY", {"ip", "domain", "url", "md5", "sha256"}),
    "threatfox": (threatfox, "ABUSECH_AUTH_KEY", {"ip", "domain", "url", "md5", "sha1", "sha256"}),
    "malwarebazaar": (malwarebazaar, "ABUSECH_AUTH_KEY", {"md5", "sha1", "sha256"}),
}
