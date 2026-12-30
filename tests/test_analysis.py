"""Regression tests for detector false positives and dead checks found in the 2026-12-30 audit.

Run: python -m unittest discover -s tests
Each case is a minimal synthetic report shaped like what a real browser sent
(Chrome 158 stable / Firefox 157 on Linux, measured against this server).
"""
from __future__ import annotations

import json
import unittest
from pathlib import Path

from dactyloscope import analysis, known, server
from dactyloscope.known import KnownShapes

KNOWN = KnownShapes().load()
CHROME_UA = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
CHROME_ACCEPT_158 = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/jxl,image/avif,image/webp,image/apng,"
                     "*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")


class FakeConn:
    def __init__(self, scheme: str) -> None:
        self.scheme = scheme


class FakeReq:
    def __init__(self, headers, scheme="http", version="1.1"):
        self.headers = headers
        self.conn = FakeConn(scheme)
        self.version = version

    def header(self, name):
        for k, v in self.headers:
            if k.lower() == name.lower():
                return v
        return None


def chrome_insecure_headers(host="dacty.test:9080"):
    # Real Chrome 158 navigation to http://<non-loopback host>: no Client Hints, no Fetch Metadata, gzip/deflate only.
    return [("Host", host), ("Connection", "keep-alive"), ("Upgrade-Insecure-Requests", "1"), ("User-Agent", CHROME_UA),
            ("Accept", CHROME_ACCEPT_158), ("Accept-Encoding", "gzip, deflate"), ("Accept-Language", "en-US,en;q=0.9")]


def chrome_secure_headers(host="127.0.0.1:9080"):
    return [("Host", host), ("Connection", "keep-alive"),
            ("sec-ch-ua", '"Chromium";v="158", "Not.A/Brand";v="24", "Google Chrome";v="158"'),
            ("sec-ch-ua-mobile", "?0"), ("sec-ch-ua-platform", '"Linux"'), ("Upgrade-Insecure-Requests", "1"),
            ("User-Agent", CHROME_UA), ("Accept", CHROME_ACCEPT_158), ("Sec-Fetch-Site", "none"),
            ("Sec-Fetch-Mode", "navigate"), ("Sec-Fetch-User", "?1"), ("Sec-Fetch-Dest", "document"),
            ("Accept-Encoding", "gzip, deflate, br, zstd"), ("Accept-Language", "en-US,en;q=0.9")]


def net_for(req):
    net = {"scheme": req.conn.scheme, "http_version": req.version, "tls": None, "h2": None}
    net["http"] = {"headers": [list(h) for h in req.headers], "user_agent": req.header("user-agent"), "version": req.version}
    net["http"]["match"] = analysis.match_http(req, net)
    return net


def ids(result, sev=("fail", "warn")):
    return {x["id"] for x in result["findings"] if x["severity"] in sev}


class SecureContextTests(unittest.TestCase):
    def test_secure_origin(self):
        self.assertTrue(analysis.secure_origin("https", "example.com"))
        self.assertTrue(analysis.secure_origin("http", "127.0.0.1:8080"))
        self.assertTrue(analysis.secure_origin("http", "localhost"))
        self.assertTrue(analysis.secure_origin("http", "app.localhost:3000"))
        self.assertTrue(analysis.secure_origin("http", "[::1]:8080"))
        self.assertFalse(analysis.secure_origin("http", "192.168.1.5:8080"))
        self.assertFalse(analysis.secure_origin("http", "dacty.test:9080"))

    def test_insecure_chrome_headers_are_known(self):
        m = analysis.match_http(FakeReq(chrome_insecure_headers()), {})
        self.assertEqual(m["differences"], [], m)

    def test_secure_chrome_still_needs_client_hints(self):
        hdrs = [h for h in chrome_secure_headers() if not h[0].startswith("sec-ch")]
        m = analysis.match_http(FakeReq(hdrs), {})
        self.assertIn("Client Hints", [d["what"] for d in m["differences"]])

    def test_insecure_chrome_js_surface_is_clean(self):
        req = FakeReq(chrome_insecure_headers())
        apis = {k: False for k in known.SECURE_CONTEXT_APIS}
        apis.update({k: True for k, fam in known.API_FAMILY.items() if fam == "chrome" and k not in known.SECURE_CONTEXT_APIS})
        probes = {"document": {"isSecureContext": False, "visibility": "visible"},
                  "navigator": {"userAgent": CHROME_UA, "vendor": "Google Inc.", "productSub": "20030107", "languages": ["en-US", "en"],
                                "platform": "Linux x86_64", "plugins": [{}] * 5, "userAgentData": None, "connection": {"rtt": 50, "downlink": 10}},
                  "apis": apis}
        r = analysis.analyse(probes, net_for(req), KNOWN)
        self.assertEqual(ids(r), set(), r["findings"])

    def test_secure_only_apis_in_insecure_context_is_a_tell(self):
        req = FakeReq(chrome_insecure_headers())
        probes = {"document": {"isSecureContext": False},
                  "apis": {"navigator.userAgentData": True, "navigator.deviceMemory": True, "crypto.subtle": True}}
        r = analysis.analyse(probes, net_for(req), KNOWN)
        self.assertIn("apis.secure_only_exposed", ids(r, ("fail",)))


class HeaderValueTests(unittest.TestCase):
    def test_chrome_158_accept_with_jxl(self):
        m = analysis.match_http(FakeReq(chrome_secure_headers()), {})
        self.assertEqual(m["differences"], [], m)

    def test_brave_brand_is_not_a_spoof(self):
        req = FakeReq(chrome_secure_headers())
        req.headers = [(k, '"Brave";v="158", "Chromium";v="158", "Not_A Brand";v="24"' if k == "sec-ch-ua" else v) for k, v in req.headers]
        r = analysis.analyse({}, net_for(req), KNOWN)
        self.assertNotIn("http.ch_ua_brand", ids(r))
        self.assertIn("http.ch_ua_derivative", ids(r, ("info",)))

    def test_unbranded_chrome_claim_still_fails(self):
        req = FakeReq(chrome_secure_headers())
        req.headers = [(k, '"Chromium";v="158", "Not_A Brand";v="24"' if k == "sec-ch-ua" else v) for k, v in req.headers]
        r = analysis.analyse({}, net_for(req), KNOWN)
        self.assertIn("http.ch_ua_brand", ids(r, ("fail",)))


class TlsTests(unittest.TestCase):
    def _shape(self, name):
        return next(r["shape"] for r in KNOWN.tls if r["file"] == name)

    def _net(self, shape, ua):
        m = KNOWN.match_tls(shape)
        return {"scheme": "https", "http_version": "1.1", "h2": None,
                "tls": {"shape": shape, "match": m, "ja3": {"hash": "x"}, "ja4": {"hash": "y"}, "decoded": {"grease": {"extensions": 2}}},
                "http": {"user_agent": ua, "headers": []}}

    def test_chrome_newer_than_references_is_not_a_major_mismatch(self):
        r = analysis.analyse({}, self._net(self._shape("chrome-152-stable-clienthello.json"), CHROME_UA), KNOWN)
        self.assertNotIn("tls.major_mismatch", ids(r))
        self.assertIn("tls.newer_than_references", ids(r, ("info",)))

    def test_old_shape_with_new_major_still_warns(self):
        r = analysis.analyse({}, self._net(self._shape("chrome-147-clienthello.json"), CHROME_UA), KNOWN)
        self.assertIn("tls.major_mismatch", ids(r))

    def test_firefox_157_shape_is_known(self):
        names = [r["label"] for r in KNOWN.tls]
        self.assertIn("Firefox 157", names)
        sh = self._shape("firefox-157-clienthello.json")
        self.assertTrue(KNOWN.match_tls(sh)["known"])
        # Firefox 157 dropped ffdhe2048/3072; the 154 reference alone would call it unknown.
        self.assertFalse(not analysis.tls_mod.compare_shapes(sh, self._shape("firefox-154-clienthello.json")))


class JsTests(unittest.TestCase):
    def _run(self, probes, ua=CHROME_UA):
        return analysis.analyse(probes, {"http": {"user_agent": ua, "headers": []}}, KNOWN)

    def test_background_tab_outer_zero(self):
        sc = {"outerWidth": 0, "outerHeight": 0, "innerWidth": 921, "innerHeight": 892}
        self.assertNotIn("screen.outer_zero", ids(self._run({"screen": sc, "document": {"visibility": "hidden"}})))
        self.assertIn("screen.outer_zero", ids(self._run({"screen": sc, "document": {"visibility": "visible"}})))

    def test_high_entropy_checks_are_live(self):
        nav = {"userAgentData": {"brands": [], "platform": "Linux"}}
        r = self._run({"navigator": nav, "uadata": {"supported": True, "highEntropy": {"uaFullVersion": "147.0.7000.1"}}})
        self.assertIn("nav.uadata_fullversion", ids(r))

    def test_tz_no_dst_only_for_zones_with_dst(self):
        moscow = {"iana": "Europe/Moscow", "offsetNow": -180, "offsetJan": -180, "offsetJul": -180}
        self.assertFalse(ids(self._run({"timezone": moscow})) & {"tz.no_dst", "tz.seasonal_mismatch"})
        berlin = {"iana": "Europe/Berlin", "offsetJan": -60, "offsetJul": -60}
        self.assertIn("tz.no_dst", ids(self._run({"timezone": berlin})))
        phoenix_with_dst = {"iana": "America/Phoenix", "offsetJan": 420, "offsetJul": 360}
        self.assertIn("tz.seasonal_mismatch", ids(self._run({"timezone": phoenix_with_dst})))


class SeedSigningTests(unittest.TestCase):
    def setUp(self):
        self.app = server.App(KNOWN, Path("/dev/null"), seed_key=b"k" * 32)
        self.req = FakeReq(chrome_secure_headers(), scheme="https")

    def _seed(self):
        net = {"scheme": "https", "http": {"user_agent": CHROME_UA, "received": 1798666955.25, "n": 3.0}, "tls": None}
        net = server._canon(json.loads(json.dumps(net)))
        return net, server.seed_signature(self.app.seed_key, net)

    def _analyze(self, body):
        req = FakeReq([("User-Agent", CHROME_UA)], scheme="https")
        req.body = json.dumps(body).encode()
        req.method, req.path = "POST", "/analyze"
        req.conn.id, req.conn.http_version, req.conn.tls = "c", "1.1", None
        return json.loads(self.app.analyze(req).body)

    def test_roundtrip_verifies(self):
        net, sig = self._seed()
        # What the page posts back has been through JSON.parse/JSON.stringify.
        r = self._analyze({"network": json.loads(json.dumps(net)), "network_sig": sig, "probes": {}})
        self.assertEqual(r["network"]["seed_integrity"], "verified")
        self.assertFalse({"integrity.seed_tampered", "integrity.seed_unsigned"} & ids(r["analysis"]))

    def test_edited_network_is_flagged(self):
        net, sig = self._seed()
        net["http"]["user_agent"] = "edited"
        r = self._analyze({"network": net, "network_sig": sig, "probes": {}})
        self.assertIn("integrity.seed_tampered", ids(r["analysis"], ("fail",)))

    def test_missing_signature_is_flagged(self):
        net, _ = self._seed()
        r = self._analyze({"network": net, "probes": {}})
        self.assertIn("integrity.seed_unsigned", ids(r["analysis"], ("fail",)))


if __name__ == "__main__":
    unittest.main()
