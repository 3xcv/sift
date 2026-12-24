<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=waving&color=0:0d1117,100:2ea44f&height=180&section=header&text=Sift&fontSize=56&fontColor=ffffff&fontAlignY=34&desc=IOC%20extraction%20and%20threat-intel%20enrichment%20for%20SOC%20triage&descAlignY=56&descSize=17" alt="Sift: IOC extraction and threat-intel enrichment for SOC triage" width="100%"/>
</p>

<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=Fira+Code&weight=500&size=19&pause=1200&color=2EA44F&center=true&vCenter=true&width=640&lines=IOC%20extraction%20from%20any%20alert%20text;5%20threat-intel%20sources%2C%20one%20verdict;Defanged%20ticket%20notes%20in%20seconds" alt="IOC extraction from any alert text · 5 threat-intel sources, one verdict · Defanged ticket notes in seconds"/>
</p>

<p align="center">
  <a href="https://github.com/3xcv/sift/actions/workflows/tests.yml"><img src="https://img.shields.io/github/actions/workflow/status/3xcv/sift/tests.yml?branch=main&style=for-the-badge&label=tests&labelColor=0d1117" alt="tests"/></a>
  <a href="https://github.com/3xcv/sift/releases/latest"><img src="https://img.shields.io/github/v/release/3xcv/sift?style=for-the-badge&labelColor=0d1117&color=00d4ff" alt="latest release"/></a>
  <img src="https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&labelColor=0d1117" alt="Python: 3.10+"/>
  <img src="https://img.shields.io/badge/Dependencies-none-2ea44f?style=for-the-badge&labelColor=0d1117" alt="Dependencies: none"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge&labelColor=0d1117" alt="License: MIT"/>
</p>
<p align="center">
  <img src="https://img.shields.io/badge/Sources-AbuseIPDB%20%C2%B7%20VT%20%C2%B7%20URLhaus%20%C2%B7%20ThreatFox%20%C2%B7%20MalwareBazaar-0f3460?style=for-the-badge&labelColor=0d1117" alt="Sources: AbuseIPDB · VT · URLhaus · ThreatFox · MalwareBazaar"/>
</p>

<p align="center"><a href="#quick-start">Quick start</a> · <a href="#real-use">Real use</a> · <a href="#how-it-decides">How it decides</a> · <a href="#safety-of-the-tool-itself">Safety of the tool itself</a> · <a href="#tests">Tests</a> · <a href="#limitations">Limitations</a></p>

---

<p align="center"><img src="docs/demo.gif" alt="Sift triaging an EDR alert: indicators extracted, enriched and scored" width="100%"/></p>

Sift handles the first step of almost every SOC alert: **"are these IPs, domains, URLs and hashes known to be
bad?"** You paste in the alert text as it is, defanged or not. Sift pulls out every indicator, checks it against
five free threat-intel sources, scores it, gives a verdict and a next action, and writes a defanged note you can
paste straight into the ticket.

```
 alert / email / log text ─> extract ─────────────────> enrich ───────────────────> verdict ──┬─> terminal table
 (defanged is fine)          refang, dedupe,            AbuseIPDB   VirusTotal      highest     ├─> report.md (ticket)
                             classify, mark             URLhaus     ThreatFox       score wins  └─> results.json
                             internal IPs               MalwareBazaar  (24 h cache)
```

It is pure Python 3.10+ standard library: the HTTP client, cache, extractor and report writer have no third-party
dependencies.

**What this project demonstrates:** alert triage the way an L1 analyst does it, threat-intel source knowledge
(what each feed is good at, and what "not listed" does and doesn't mean), safe IOC handling (defanging, never
sending internal addresses to third parties, never linking to live malware), REST API integration with rate limits
and caching, and testable design: every source is tested offline against recorded-shape answers.

| Document | Contents |
|---|---|
| [docs/SOURCES.md](docs/SOURCES.md) | each source, how its answer becomes a score, API keys and rate limits |
| [docs/TRIAGE.md](docs/TRIAGE.md) | what to do with each verdict: the L1 playbook behind the recommended actions |
| [docs/sample-report.md](docs/sample-report.md) | the ticket note Sift writes for the demo alert |

## Quick start

```bash
python -m sift demo
```

No keys and no network needed. Sift reads a sample EDR alert (a phishing link, then a PowerShell download, then
C2 beaconing), looks everything up against **simulated** API answers, and writes `output/report.md` and
`output/results.json`.

```
VERDICT     SCORE  TYPE    INDICATOR                                                          SOURCES
MALICIOUS     100  ip      203[.]0[.]113[.]45                                                 AbuseIPDB 100, VirusTotal 95, URLhaus 85, ThreatFox 100
MALICIOUS      95  url     hxxp://cdn-update[.]example/patch/kb5021[.]exe                     VirusTotal 95, URLhaus 90
MALICIOUS      95  sha256  4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e   VirusTotal 95, URLhaus 90, MalwareBazaar 95
MALICIOUS      95  sha256  275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f   VirusTotal 95
MALICIOUS      85  domain  cdn-update[.]example                                               VirusTotal 80, URLhaus 85
MALICIOUS      80  domain  invoice-portal[.]example                                           VirusTotal 80
MALICIOUS      80  url     hxxps://invoice-portal[.]example/office365/login[.]php             VirusTotal 80
SUSPICIOUS     50  ip      198[.]51[.]100[.]23                                                AbuseIPDB 41, VirusTotal 50
UNKNOWN         -  email   billing[@]invoice-portal[.]example
UNKNOWN         -  sha256  9b8a7c6d5e4f30211f2e3d4c5b6a79881a2b3c4d5e6f708192a3b4c5d6e7f809
CLEAN           0  ip      192[.]0[.]2[.]10
INTERNAL        -  ip      10[.]20[.]30[.]15
```

The demo uses only fictional indicators: RFC 5737 documentation IPs, the reserved `.example` domain, made-up
hashes, and the harmless EICAR antivirus test file.

## Real use

1. Get free API keys (details in [docs/SOURCES.md](docs/SOURCES.md)). Any source without a key is skipped, so
   one key is enough to start.

   | Environment variable | Source | Free account |
   |---|---|---|
   | `ABUSEIPDB_API_KEY` | AbuseIPDB | abuseipdb.com |
   | `VT_API_KEY` | VirusTotal | virustotal.com |
   | `ABUSECH_AUTH_KEY` | URLhaus, ThreatFox, MalwareBazaar (one key for all three) | auth.abuse.ch |

   ```powershell
   $env:VT_API_KEY = "..."          # PowerShell
   ```
   ```bash
   export VT_API_KEY=...            # Linux / macOS
   ```

2. Run it on whatever you have:

   ```bash
   python -m sift enrich 185.220.101.4 hxxp://bad[.]site/x.exe     # indicators on the command line
   python -m sift enrich -f alert.txt                               # a saved alert, email or log
   Get-Clipboard | python -m sift enrich                            # whatever is on the clipboard (PowerShell)
   python -m sift enrich -f alert.txt --format md -o ticket.md      # the ticket note
   python -m sift enrich -f alert.txt --format json                 # for a SOAR playbook or script
   python -m sift extract -f alert.txt --defang                     # only list the indicators, no lookups
   ```

`enrich` exits with code **2** when anything is malicious, so a script can act on the result.

## How it decides

- **Extraction** refangs `hxxp`, `[.]`, `(.)`, `[dot]`, `[@]` and similar, then finds IPv4 and IPv6 addresses,
  domains, URLs, emails and MD5/SHA-1/SHA-256 hashes. The host of each URL and email is also checked as a domain or IP on
  its own, because a domain is often known-bad before the exact URL is. File names like `invoice.pdf.exe` and
  Windows `DOMAIN\user` names are not mistaken for domains. IPv6 candidates are validated with `ipaddress`, so
  times (`10:00:01`) and MAC addresses are not mistaken for addresses. An IPv4-mapped address (`::ffff:1.2.3.4`)
  is looked up as its IPv4 address.
- **Internal addresses** (private, loopback, link-local, multicast) are never sent to any source: they would leak
  your network layout and return nothing useful.
- **Scoring:** each source turns its answer into a 0-100 malice score, or *no data*
  ([docs/SOURCES.md](docs/SOURCES.md) has the exact rules). The verdict uses the **highest** score, because one
  confident source (a ThreatFox C2 listing, a MalwareBazaar sample) is enough to act on.

  | Highest score | Verdict |
  |---|---|
  | 70-100 | malicious |
  | 30-69 | suspicious |
  | 0-29 | clean |
  | no source has data | unknown |

- **"Not listed" is not "clean".** Only an answer that actually rates the indicator (AbuseIPDB 0%, VirusTotal
  0 detections) can make it clean. A brand-new phishing domain is in no feed yet, so it comes out unknown, not
  clean.

## Safety of the tool itself

- Every indicator is defanged in every output, so nothing in a ticket is clickable by accident.
- Source links point to the intel page about an indicator, never to the indicator itself, and never to a
  download of a malware sample.
- Keys are read from environment variables only. They are never written to the cache, the reports or the logs.
- The cache (`~/.sift-cache.json`, 24 hours) stores API answers only. It is written atomically, and a corrupt cache
  is ignored rather than trusted.
- One source failing (bad key, rate limit, network down) is reported and does not lose the other sources' answers.

## Tests

```bash
python -m unittest discover -s tests -v
```

23 tests: extraction and refanging edge cases, every source's parser against found / not-found / error answers,
the scoring thresholds, cache behaviour, a source failing mid-run, and the whole demo end to end. They run offline.
CI runs them on Linux and Windows with Python 3.10 to 3.13.

## Limitations

- Email addresses are listed but not looked up; for phishing, check the sender domain (which Sift does check) and
  the message headers.
- Free tiers are slow on purpose: VirusTotal allows 4 lookups a minute, so Sift waits 15 s between them. A big
  alert with many indicators takes a few minutes the first time; the cache makes repeats instant.
- A verdict is a starting point for an analyst, not a replacement for one. Reputation changes, and shared hosting
  or CDN IPs can carry reports that have nothing to do with your alert.

## Project layout

```
sift/
  extract.py   refang, defang, find and classify indicators
  sources.py   HTTP client with cache, and one function per source (lookup + parse)
  enrich.py    runs the sources, combines scores into a verdict and action
  report.py    terminal table, Markdown and JSON
  demo.py      sample alert and simulated API answers
  __main__.py  command line
tests/test_sift.py
docs/          SOURCES.md, TRIAGE.md, sample-report.md
```

## License

MIT. See [LICENSE](LICENSE).
