# Triage playbook: what to do with each verdict

Sift's verdict answers one question: *what does threat intel say about this indicator?* The alert's context
(which host, which user, what happened before and after) still decides the case. This is the L1 playbook behind
the action Sift prints for each verdict.

## Malicious (score 70+)

1. **Contain.** Block the IP, domain or URL at the firewall, proxy or DNS filter. Block the hash in the EDR. If an
   internal host ran the file or talked to a C2 address, isolate the host.
2. **Scope.** Search the SIEM for the same indicator over the last 7-30 days: which other hosts contacted it, and
   did anyone else receive the same email or file?
3. **Escalate** to L2 / incident response with the Sift report attached, and say what you already contained.
4. **Check for false positives first** if the only hit is an IP: shared hosting, CDN and cloud IPs can carry old
   reports from another customer. A hit on a URL or a hash is much more specific.

## Suspicious (score 30-69)

1. Search the SIEM for related activity: other connections from the same host, the same user, the same time.
2. Ask the user or asset owner whether the activity is expected (a new tool, a scan by IT, travel).
3. Add the indicator to a watchlist. Escalate if it shows up again or the context gets worse.
4. Common cases: an IP that scanned you (AbuseIPDB 20-60%), or a file one or two AV engines flag.

## Clean (score under 30, at least one source rated it)

1. Close as benign **only if the alert context agrees**. A clean IP can still be the destination of an exfiltration
   to a legitimate cloud service.
2. Write the date in the ticket: reputation changes, and today's clean domain can be tomorrow's phishing site.

## Unknown (no source has data)

This is the verdict that needs the most thought. New phishing domains and freshly compiled malware are in no feed
yet.

1. Domain: check its age (WHOIS). A domain registered this week that imitates a brand is a strong phishing sign.
2. File: submit it to a sandbox (VirusTotal, ANY.RUN, Hybrid Analysis) if policy allows uploading it, or ask L2.
3. URL: open it in a sandbox or URL scanner (urlscan.io), never on your own workstation.
4. Judge from the alert: a file dropped by PowerShell from an email link is suspicious whatever the feeds say.

## Internal

Private and reserved IPs are never sent to outside sources. Investigate the host: look it up in the asset
inventory, check its EDR timeline and logon events, and find out who uses it.

## Writing it up

`python -m sift enrich -f alert.txt --format md -o ticket.md` gives a note with every indicator defanged, a source
link for each finding, and the reasoning. Paste it into the ticket, then add your own conclusion: what happened,
what you contained, and what is left for L2.
