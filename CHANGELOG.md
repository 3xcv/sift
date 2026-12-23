# Changelog

## 1.1.0 (2026-12-24)

- **IPv6 indicators are extracted** from free text and from URL hosts (`http://[2001:db8::1]/`), validated with
  `ipaddress` and written compressed. Times like `10:00:01`, MAC addresses and `std::vector` are not mistaken
  for addresses. An IPv4-mapped address is looked up as its IPv4 address. The RFC 3849 documentation prefix
  counts as public for demos, like RFC 5737.
- **Fix: ThreatFox IPv6 matches are exact.** The `ip:port` prefix test would have matched a different IPv6
  address.

## 1.0.0 (2026-12-22)

- IOC extraction from free text: IPv4, domains, URLs, email addresses, MD5/SHA-1/SHA-256. Refangs `hxxp`, `[.]`,
  `[@]` and similar, dedupes, and checks the hosts of URLs and emails as separate indicators.
- Skips file names (`invoice.pdf.exe`) and `DOMAIN\user` names that look like domains, and marks private, loopback
  and reserved IPs as internal so they are never sent to a third party.
- Five sources: AbuseIPDB, VirusTotal, URLhaus, ThreatFox, MalwareBazaar. Each gives a 0-100 score or "no data".
- Verdicts (malicious / suspicious / clean / unknown / internal) with a recommended L1 action for each.
- Outputs: terminal table, Markdown ticket note, JSON. Every indicator is defanged in every output.
- 24-hour answer cache and VirusTotal free-tier pacing (4 requests a minute).
- Offline demo with simulated API answers. 23 tests, CI on Linux and Windows (Python 3.10 to 3.13).
