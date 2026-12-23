import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from contextlib import redirect_stderr, redirect_stdout
from unittest import mock

from sift import demo, sources
from sift.__main__ import main
from sift.enrich import enrich, verdict
from sift.extract import defang, extract, refang
from sift.sources import Http, SourceError


def types(text):
    return [(i["type"], i["value"]) for i in extract(text)]


class Extract(unittest.TestCase):
    def test_refang_common_styles(self):
        self.assertEqual(refang("hxxps://evil[.]com/a"), "https://evil.com/a")
        self.assertEqual(refang("1.2.3(.)4 evil[dot]net bob[@]x{.}org"), "1.2.3.4 evil.net bob@x.org")

    def test_defang_round_trips(self):
        for v in ("https://evil.com/x.php", "8.8.4.4", "a@b.org"):
            self.assertNotIn(".", defang(v).replace("[.]", ""))
            self.assertEqual(refang(defang(v)), v)

    def test_finds_each_type_once(self):
        got = types("8.8.8.8 and 8.8.8.8 again, evil.com, EVIL.com, "
                    "d41d8cd98f00b204e9800998ecf8427e da39a3ee5e6b4b0d3255bfef95601890afd80709")
        self.assertEqual(got, [("ip", "8.8.8.8"), ("domain", "evil.com"),
                               ("md5", "d41d8cd98f00b204e9800998ecf8427e"),
                               ("sha1", "da39a3ee5e6b4b0d3255bfef95601890afd80709")])

    def test_url_host_is_also_checked_and_not_doubled(self):
        got = types("see hxxp://bad[.]example/x.exe, then http://203.0.113.9:8080/p")
        self.assertIn(("url", "http://bad.example/x.exe"), got)
        self.assertIn(("domain", "bad.example"), got)
        self.assertIn(("ip", "203.0.113.9"), got)
        self.assertEqual(len(got), 4)

    def test_file_names_and_windows_users_are_not_domains(self):
        got = types(r"ran invoice.pdf.exe and payload.ps1 as CORP\j.smith from report.docx")
        self.assertEqual(got, [])

    def test_private_ips_are_marked_internal(self):
        scopes = {i["value"]: i["scope"] for i in extract("10.1.2.3 192.168.0.5 127.0.0.1 8.8.8.8 224.0.0.1")}
        self.assertEqual(scopes, {"10.1.2.3": "private", "192.168.0.5": "private", "127.0.0.1": "loopback",
                                  "8.8.8.8": "public", "224.0.0.1": "reserved"})

    def test_ipv6_addresses(self):
        found = extract("from 2001:DB8:0:0::bad:1 at 10:00:01, MAC 00:1a:2b:3c:4d:5e, std::vector, a :: b, "
                                "url hxxp://[2001:db8::66]:8080/x, fd12::9, ::ffff:203.0.113.7, 2606:4700:4700::1111")
        ips = {i["value"]: i["scope"] for i in found if i["type"] == "ip"}
        self.assertEqual(ips, {"2001:db8::bad:1": "public", "2001:db8::66": "public", "fd12::9": "private",
                               "203.0.113.7": "public", "2606:4700:4700::1111": "public"})

    def test_invalid_ip_not_extracted(self):
        self.assertEqual(types("version 999.1.1.1"), [])


IP = {"type": "ip", "value": "203.0.113.45", "scope": "public"}
URL = {"type": "url", "value": "http://bad.example/x.exe", "scope": "public"}
SHA = {"type": "sha256", "value": "a" * 64, "scope": "public"}


class Parsers(unittest.TestCase):
    def test_abuseipdb(self):
        f = sources.parse_abuseipdb(IP, demo.RESPONSES[("api.abuseipdb.com", "203.0.113.45")])
        self.assertEqual(f["score"], 100)
        self.assertIn("1284 reports", f["summary"])
        whitelisted = {"data": {"abuseConfidenceScore": 60, "isWhitelisted": True}}
        self.assertEqual(sources.parse_abuseipdb(IP, whitelisted)["score"], 0)
        with self.assertRaises(SourceError):
            sources.parse_abuseipdb(IP, {"errors": [{"detail": "bad"}]})

    def test_virustotal_scores_and_not_found(self):
        self.assertEqual([sources.vt_score(m, 0) for m in (0, 1, 2, 3, 4, 10)], [0, 50, 60, 70, 80, 95])
        self.assertEqual(sources.vt_score(0, 3), 30)
        self.assertIsNone(sources.parse_virustotal(SHA, {"_not_found": True})["score"])
        f = sources.parse_virustotal(SHA, demo.RESPONSES[("www.virustotal.com", demo.EICAR)])
        self.assertEqual(f["score"], 95)
        self.assertIn("62/72", f["summary"])

    def test_virustotal_url_ids(self):
        self.assertEqual(sources.vt_id({"type": "url", "value": "http://a.b/"}), "aHR0cDovL2EuYi8")
        f = sources.parse_virustotal(URL, {"_not_found": True})
        self.assertRegex(f["link"], r"/gui/url/[0-9a-f]{64}$")

    def test_urlhaus(self):
        self.assertIsNone(sources.parse_urlhaus(URL, {"query_status": "no_results"})["score"])
        online = sources.parse_urlhaus(URL, {"query_status": "ok", "url_status": "online", "threat": "malware_download"})
        offline = sources.parse_urlhaus(URL, {"query_status": "ok", "url_status": "offline"})
        self.assertEqual((online["score"], offline["score"]), (90, 70))
        with self.assertRaises(SourceError):
            sources.parse_urlhaus(URL, {"query_status": "unknown_auth_key"})

    def test_threatfox_keeps_only_exact_ip_matches(self):
        near_miss = {"query_status": "ok", "data": [{"ioc": "203.0.113.450:80", "confidence_level": 100}]}
        self.assertIsNone(sources.parse_threatfox(IP, near_miss)["score"])
        hit = sources.parse_threatfox(IP, demo.RESPONSES[("threatfox-api.abuse.ch", "203.0.113.45")])
        self.assertEqual(hit["score"], 100)
        low = {"query_status": "ok", "data": [{"ioc": "203.0.113.45:443", "confidence_level": 25}]}
        self.assertEqual(sources.parse_threatfox(IP, low)["score"], 60)  # a listing is never weaker than 60

    def test_threatfox_ipv6_port_is_not_a_prefix_match(self):
        v6 = {"type": "ip", "value": "2001:db8::5", "scope": "public"}
        rows = lambda *iocs: {"query_status": "ok", "data": [{"ioc": i, "confidence_level": 90} for i in iocs]}
        self.assertIsNone(sources.parse_threatfox(v6, rows("2001:db8::5:1234:443"))["score"])
        self.assertEqual(sources.parse_threatfox(v6, rows("[2001:db8::5]:443"))["score"], 90)
        self.assertEqual(sources.parse_threatfox(v6, rows("2001:db8::5:8443"))["score"], 90)

    def test_malwarebazaar(self):
        self.assertIsNone(sources.parse_malwarebazaar(SHA, {"query_status": "hash_not_found"})["score"])
        self.assertEqual(sources.parse_malwarebazaar(SHA, demo.RESPONSES[("mb-api.abuse.ch", demo.PAYLOAD)])["score"], 95)


def fi(score):
    return {"source": "x", "score": score, "summary": "", "link": None, "details": {}}


class Verdicts(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual(verdict([]), ("unknown", None))
        self.assertEqual(verdict([fi(None)]), ("unknown", None))
        self.assertEqual(verdict([fi(0), fi(None)]), ("clean", 0))
        self.assertEqual(verdict([fi(0), fi(30)]), ("suspicious", 30))
        self.assertEqual(verdict([fi(10), fi(70)]), ("malicious", 70))

    def test_missing_keys_skip_sources(self):
        results, skipped = enrich([IP], {}, http=None)
        self.assertEqual(set(skipped), set(sources.SOURCES))
        self.assertEqual(results[0]["verdict"], "unknown")

    def test_internal_ip_is_never_looked_up(self):
        http = demo.DemoHttp()
        results, _ = enrich(extract("10.0.0.5"), demo.KEYS, http)
        self.assertEqual((results[0]["verdict"], http.calls), ("internal", []))

    def test_one_failing_source_keeps_the_others(self):
        class Flaky(demo.DemoHttp):
            def request(self, method, url, **kw):
                if "virustotal" in url:
                    raise SourceError("HTTP 429: rate limit reached")
                return super().request(method, url, **kw)
        results, _ = enrich([IP], demo.KEYS, Flaky())
        self.assertEqual(results[0]["verdict"], "malicious")
        self.assertEqual(results[0]["errors"], ["virustotal: HTTP 429: rate limit reached"])


class FakeResp(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


class HttpCache(unittest.TestCase):
    def test_second_call_is_served_from_cache_and_persisted(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            with mock.patch("urllib.request.urlopen", side_effect=lambda *a, **k: FakeResp(b'{"ok": 1}')) as op:
                h = Http(path)
                self.assertEqual(h.request("GET", "https://x.test/a"), {"ok": 1})
                self.assertEqual(h.request("GET", "https://x.test/a"), {"ok": 1})
                self.assertEqual(op.call_count, 1)
                h.save()
                self.assertEqual(Http(path).request("GET", "https://x.test/a"), {"ok": 1})
                self.assertEqual(op.call_count, 1)

    def test_corrupt_cache_is_ignored(self):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "c.json")
            Path(path).write_text("{not json")
            self.assertEqual(Http(path).cache, {})

    def test_network_error_becomes_source_error(self):
        import urllib.error
        with mock.patch("urllib.request.urlopen", side_effect=urllib.error.URLError("down")):
            with self.assertRaises(SourceError):
                Http().request("GET", "https://x.test/")


class Cli(unittest.TestCase):
    def run_main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_demo_end_to_end(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, _ = self.run_main("demo", "--out", d)
            self.assertEqual(code, 0)
            self.assertIn("MALICIOUS", out)
            report = Path(d, "report.md").read_text(encoding="utf-8")
            self.assertIn("203[.]0[.]113[.]45", report)
            self.assertNotIn("http://cdn-update.example", report)  # every indicator in the report is defanged
            data = json.loads(Path(d, "results.json").read_text(encoding="utf-8"))
            by_value = {r["value"]: r["verdict"] for r in data["results"]}
            self.assertEqual(by_value["203.0.113.45"], "malicious")
            self.assertEqual(by_value["198.51.100.23"], "suspicious")
            self.assertEqual(by_value["192.0.2.10"], "clean")
            self.assertEqual(by_value["10.20.30.15"], "internal")
            self.assertEqual(by_value[demo.UNKNOWN], "unknown")

    def test_extract_command(self):
        code, out, _ = self.run_main("extract", "--defang", "hxxp://evil[.]com/a")
        self.assertEqual(code, 0)
        self.assertIn("hxxp://evil[.]com/a", out)

    def test_enrich_exit_code_2_when_malicious(self):
        with mock.patch.dict(os.environ, demo.KEYS), mock.patch("sift.__main__.Http", lambda *a: demo.DemoHttp()):
            code, out, _ = self.run_main("enrich", "203.0.113.45", "--format", "json")
        self.assertEqual(code, 2)
        self.assertEqual(json.loads(out)["results"][0]["verdict"], "malicious")


if __name__ == "__main__":
    unittest.main()
