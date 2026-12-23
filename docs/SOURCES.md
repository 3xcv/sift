# Sources and scoring

Each source returns a **score from 0 to 100**, or **no data** when it knows nothing about the indicator. The
verdict uses the highest score (see the README). These are the exact rules in `sift/sources.py`.

| Source | Answers for | What it is good at | Free limit |
|---|---|---|---|
| AbuseIPDB | IP | community reports of attacks: scanning, brute force, spam | 1,000 checks a day |
| VirusTotal | IP, domain, URL, hash | ~70-90 antivirus and URL scanners at once | 4 a minute, 500 a day |
| URLhaus | IP, domain, URL, MD5, SHA-256 | URLs that serve malware, and the hosts behind them | fair use |
| ThreatFox | IP, domain, URL, hashes | IOCs tied to a named malware family, e.g. C2 servers | fair use |
| MalwareBazaar | MD5, SHA-1, SHA-256 | known malware samples | fair use |

## AbuseIPDB

- Endpoint: `GET https://api.abuseipdb.com/api/v2/check?ipAddress=<ip>&maxAgeInDays=90`, header `Key: <key>`.
- **Score = `abuseConfidenceScore`** (0-100), AbuseIPDB's own estimate from recent reports.
- Score 0 when AbuseIPDB marks the IP as whitelisted (well-known services such as big DNS resolvers).
- The summary also shows the report count, Tor exit status, ISP, usage type and country. A "Data Center/Web
  Hosting" IP with reports is typical attack infrastructure; a "Fixed Line ISP" IP may be an infected home PC.
- Key: create a free account at abuseipdb.com, then **Account > API**.

## VirusTotal

- Endpoint: `GET https://www.virustotal.com/api/v3/{ip_addresses|domains|urls|files}/<id>`, header
  `x-apikey: <key>`. A URL's id is its unpadded URL-safe base64.
- Score from `last_analysis_stats`:

  | Engines saying malicious | Score |
  |---|---|
  | 10 or more | 95 |
  | 4-9 | 80 |
  | 3 / 2 / 1 | 70 / 60 / 50 |
  | 0, but 2+ say suspicious | 30 |
  | 0 | 0 |

  One engine alone is often a false positive, so 1 detection is only suspicious. Four or more independent engines
  agreeing is strong.
- HTTP 404 means VirusTotal has never seen it: **no data**, not clean.
- Free tier allows 4 requests a minute, so Sift spaces real calls 15.5 s apart. Cached answers don't wait.
- Key: free account at virustotal.com, then your profile menu > **API key**.

## URLhaus (abuse.ch)

- Endpoints: `POST https://urlhaus-api.abuse.ch/v1/{url|host|payload}/`, header `Auth-Key: <key>`.
- URL listed and still **online**: 90. Listed but offline: 70 (it was a malware URL; the host may still be bad).
- IP or domain that hosted malware URLs: 85 if any is still online, otherwise 65.
- File hash seen as a payload: 90.
- `no_results`: no data.

## ThreatFox (abuse.ch)

- Endpoint: `POST https://threatfox-api.abuse.ch/api/v1/` with JSON `search_ioc` or `search_hash`.
- **Score = the listing's confidence level, but never below 60**: a ThreatFox listing always names a malware
  family, so even low-confidence entries deserve a look.
- ThreatFox stores IPs as `ip:port` and its search is not exact, so Sift keeps only results whose IOC is the IP
  itself or `ip:<port>`. Without this check, `1.2.3.4` would match `1.2.3.45`.
  For IPv6 a prefix test would also be wrong (`2001:db8::5` is a prefix of `2001:db8::5:1234`), so Sift
  compares the address part of `[v6]:port` or `v6:port` exactly.

## MalwareBazaar (abuse.ch)

- Endpoint: `POST https://mb-api.abuse.ch/api/v1/` with `query=get_info&hash=<hash>`.
- Hash found: 95. MalwareBazaar only holds samples someone has confirmed as malware.
- `hash_not_found`: no data. A clean or brand-new file is not in it.

One free key from **auth.abuse.ch** (sign in, then **Optional > Auth-Key**) works for all three abuse.ch services.

## Errors

| What happened | What Sift reports |
|---|---|
| HTTP 401 / 403 | `API key missing, wrong or not allowed` |
| HTTP 429 | `rate limit reached, try again later` |
| network down, timeout | `network error: ...` |
| answer not JSON, or an unexpected shape | the source name and what was wrong |

A failed lookup is printed, kept in the report under the indicator, and never stops the other sources.
