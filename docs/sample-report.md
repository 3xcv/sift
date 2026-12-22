# IOC enrichment: FIN-WS-0142 EDR alert (demo)

Generated 2026-12-22 13:02 UTC by Sift. Indicators are defanged: nothing below is clickable.

**Summary:** 12 indicators: 7 malicious, 1 suspicious, 2 unknown, 1 clean, 1 internal.

| Verdict | Score | Type | Indicator | Action |
|---|---|---|---|---|
| **malicious** | 100 | ip | `203[.]0[.]113[.]45` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 95 | url | `hxxp://cdn-update[.]example/patch/kb5021[.]exe` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 95 | sha256 | `4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 95 | sha256 | `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 85 | domain | `cdn-update[.]example` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 80 | domain | `invoice-portal[.]example` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **malicious** | 80 | url | `hxxps://invoice-portal[.]example/office365/login[.]php` | Block at firewall/proxy/EDR, search SIEM for other hosts that contacted it, escalate to L2. |
| **suspicious** | 50 | ip | `198[.]51[.]100[.]23` | Search SIEM for related activity, check with the user/asset owner, watch it; escalate if it repeats. |
| **unknown** | - | email | `billing[@]invoice-portal[.]example` | Email addresses are not looked up; check the sender domain and the message headers. |
| **unknown** | - | sha256 | `9b8a7c6d5e4f30211f2e3d4c5b6a79881a2b3c4d5e6f708192a3b4c5d6e7f809` | No source has data. Judge from the alert context; sandbox the file or URL if there is doubt. |
| **clean** | 0 | ip | `192[.]0[.]2[.]10` | No detections. Close as benign if the alert context agrees; reputation can change, so note the date. |
| **internal** | - | ip | `10[.]20[.]30[.]15` | Internal address: no public intel. Investigate the host itself (EDR, asset inventory, logs). |

## Details

### `203[.]0[.]113[.]45` (ip): malicious

- **AbuseIPDB** (score 100): confidence 100%; 1284 reports in 90 days; Example Hosting Ltd, Data Center/Web Hosting/Transit, NL ([source](https://www.abuseipdb.com/check/203.0.113.45))
- **VirusTotal** (score 95): 14/94 engines malicious; 2 suspicious; Example Hosting Ltd ([source](https://www.virustotal.com/gui/ip-address/203.0.113.45))
- **URLhaus** (score 85): hosted 3 malware URLs (1 still online) ([source](https://urlhaus.abuse.ch/host/203.0.113.45/))
- **ThreatFox** (score 100): Botnet C2 server for AgentTesla, confidence 100%, first seen 2026-12-19 ([source](https://threatfox.abuse.ch/ioc/1000001/))

### `hxxp://cdn-update[.]example/patch/kb5021[.]exe` (url): malicious

- **VirusTotal** (score 95): 11/96 engines malicious ([source](https://www.virustotal.com/gui/url/1cf20eb2ab717c6f374d41fd24d10cf1d096e6bc7fe3742690e5867833082ee9))
- **URLhaus** (score 90): listed as malware_download (online); tags: AgentTesla, exe ([source](https://urlhaus.abuse.ch/url/0000001/))
- **ThreatFox** (no data): not listed

### `4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e` (sha256): malicious

- **VirusTotal** (score 95): 48/72 engines malicious; kb5021.exe; Win32 EXE; label: trojan.agenttesla/msil ([source](https://www.virustotal.com/gui/file/4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e))
- **URLhaus** (score 90): malware payload: AgentTesla, exe ([source](https://urlhaus.abuse.ch/browse.php?search=4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e))
- **ThreatFox** (no data): not listed
- **MalwareBazaar** (score 95): known malware sample: AgentTesla, exe, name kb5021.exe, first seen 2026-12-20 ([source](https://bazaar.abuse.ch/sample/4f1c2a9e7b3d5c8f0a6e1d2b9c7f3e5a8d0b4c6e2f1a9d7c3b5e8f0a2d4c6b1e/))

### `275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f` (sha256): malicious

- **VirusTotal** (score 95): 62/72 engines malicious; eicar.com; Text; label: virus.eicar/test ([source](https://www.virustotal.com/gui/file/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed
- **MalwareBazaar** (no data): not listed

### `cdn-update[.]example` (domain): malicious

- **VirusTotal** (score 80): 4/93 engines malicious; 1 suspicious; Example Registrar LLC ([source](https://www.virustotal.com/gui/domain/cdn-update.example))
- **URLhaus** (score 85): hosted 1 malware URLs (1 still online) ([source](https://urlhaus.abuse.ch/host/cdn-update.example/))
- **ThreatFox** (no data): not listed

### `invoice-portal[.]example` (domain): malicious

- **VirusTotal** (score 80): 6/93 engines malicious; 1 suspicious; Example Registrar LLC ([source](https://www.virustotal.com/gui/domain/invoice-portal.example))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed

### `hxxps://invoice-portal[.]example/office365/login[.]php` (url): malicious

- **VirusTotal** (score 80): 9/97 engines malicious; 2 suspicious ([source](https://www.virustotal.com/gui/url/7eee5c7ff69de3e0e982c39261ab641e89b5b057888412d3934ff64d56291a66))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed

### `198[.]51[.]100[.]23` (ip): suspicious

- **AbuseIPDB** (score 41): confidence 41%; 37 reports in 90 days; Example Broadband, Fixed Line ISP, BR ([source](https://www.abuseipdb.com/check/198.51.100.23))
- **VirusTotal** (score 50): 1/94 engines malicious; 1 suspicious; Example Broadband ([source](https://www.virustotal.com/gui/ip-address/198.51.100.23))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed

### `billing[@]invoice-portal[.]example` (email): unknown

- no lookups run

### `9b8a7c6d5e4f30211f2e3d4c5b6a79881a2b3c4d5e6f708192a3b4c5d6e7f809` (sha256): unknown

- **VirusTotal** (no data): never seen by VirusTotal ([source](https://www.virustotal.com/gui/file/9b8a7c6d5e4f30211f2e3d4c5b6a79881a2b3c4d5e6f708192a3b4c5d6e7f809))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed
- **MalwareBazaar** (no data): not listed

### `192[.]0[.]2[.]10` (ip): clean

- **AbuseIPDB** (score 0): confidence 0%; 0 reports in 90 days; Example Public DNS, Data Center/Web Hosting/Transit, US ([source](https://www.abuseipdb.com/check/192.0.2.10))
- **VirusTotal** (score 0): 0/94 engines malicious; Example Public DNS ([source](https://www.virustotal.com/gui/ip-address/192.0.2.10))
- **URLhaus** (no data): not listed
- **ThreatFox** (no data): not listed

### `10[.]20[.]30[.]15` (ip): internal

- no lookups run

## How the verdict is decided

Each source gives a 0-100 malice score, or no data. The verdict uses the highest score: 70 or more is malicious, 30-69 suspicious, below 30 clean. If no source has data, the verdict is unknown: absence from a feed is not proof that something is safe.
