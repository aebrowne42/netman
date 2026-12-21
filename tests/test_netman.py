"""Run with: python -m unittest discover tests   (no network needed)"""
import http.client
import json
import struct
import sys
import tempfile
import threading
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import discover
import gateway as gw
import netman
import winnet
from engine import MISSES_BEFORE_OFFLINE, Engine
from store import Store

DEVICES = '''<div id="content-sub"><h1>Device List</h1><h2>Home Network Devices&nbsp;</h2><table>
<tr><th scope="row">MAC Address</th><td class="col2">
AA:BB:CC:00:00:01
</td></tr><tr><th>IPv4 Address / Name</th><td>
10.0.0.5
 / &lt;b&gt;tv
</td></tr><tr><th>Status</th><td>on</td></tr>
<tr><th>Connection Type</th>
<td><pre>Wi-Fi <img src="x" alt="Wi-Fi 4 bars" />&nbsp; <br />5 GHz Radio-1<br />Type: Guest<br />Name: Net
</pre></td></tr><tr><th>Connection Speed</th>
</td></tr><tr><th>IPv6 Address</th><td
>fe80::1</td></tr>
<tr><th>MAC Address</th><td>aa:bb:cc:00:00:02</td></tr><tr><th>Name</th><td>old</td></tr><tr><th>Status</th><td>off</td></tr>
<tr><th>Connection Type</th><td><pre>Ethernet LAN-2
</pre></td></tr><tr><th>Connection Speed</th><td>1000Mbps fullduplex</td></tr></table>
<h2>Help</h2><table><tr><th>MAC Address</th><td>zz</td></tr></table></div>'''
FIBER = '''<h2>Rx Power Currently -200</h2><table><tr><th></th><th>Low</th><th>High</th></tr>
<tr><th>Alarm</th><td>0 (Threshold -300)</td><td>0 (Threshold -50)</td></tr>
<tr><th>Warning</th><td>0 (Threshold -285)</td><td>0 (Threshold -70)</td></tr></table>'''


class Parsing(unittest.TestCase):
    def test_devices(self):
        a, b = gw.parse_devices(DEVICES)
        self.assertEqual((a["mac"], a["ip"], a["name"], a["on"]), ("aa:bb:cc:00:00:01", "10.0.0.5", "<b>tv", True))
        self.assertEqual(a["conn"], {"kind": "wifi", "band": "5 GHz", "guest": True, "ssid": "Net"})
        self.assertEqual(a["ipv6"], ["fe80::1"])
        self.assertEqual((b["ip"], b["on"], b["conn"]), (None, False, {"kind": "ethernet", "port": 2, "speed": 1000}))

    def test_fiber(self):
        self.assertEqual(gw.parse_fiber(FIBER)["rx"], {"value": -20.0, "unit": "dBm", "alarm": [-30, -5], "warning": [-28.5, -7]})

    def test_unexpected_pages_do_not_crash(self):
        for page in ("", "<html>", "<h2>Wi-Fi Status</h2><tr><td>", "<h2>LAN Ethernet Statistics</h2><tr><th>State</th><td>up</td></tr>"):
            for fn in (gw.parse_devices, gw.parse_broadband, gw.parse_fiber, gw.parse_lan, gw.parse_sysinfo, gw.parse_logs):
                fn(page)

    def test_ranges(self):
        self.assertEqual(len(discover.parse_range("192.168.1.0/24")), 254)
        self.assertEqual(discover.parse_range("10.0.0.1-3,10.0.0.3"), ["10.0.0.1", "10.0.0.2", "10.0.0.3"])
        for bad in ("8.8.8.0/24", "10.0.0.0/8", "x", "10.0.0.9-1", ""):
            self.assertRaises(ValueError, discover.parse_range, bad)

    def test_ports(self):
        self.assertEqual(discover.parse_ports("80, 443-445"), [80, 443, 444, 445])
        for bad in ("0", "1-65535", "70000", "a", "9-1"):
            self.assertRaises(ValueError, discover.parse_ports, bad)

    def test_dns(self):
        q = discover._qname
        rec = q("_airplay._tcp.local") + struct.pack(">HHIH", 12, 1, 9, len(q("Den TV._airplay._tcp.local"))) + q("Den TV._airplay._tcp.local")
        dev = {"services": []}
        discover.merge_mdns(dev, discover.parse_dns(struct.pack(">6H", 0, 0, 0, 1, 0, 0) + rec))
        self.assertEqual(dev, {"services": ["airplay"], "name": "Den TV"})
        self.assertEqual(discover.parse_dns(struct.pack(">6H", 0, 0, 0, 1, 0, 0) + b"\xc0\x0c"), [])   # pointer loop
        self.assertEqual(discover.parse_dns(b"junk"), [])

    def test_names_and_types(self):
        self.assertEqual(discover.short_vendor("Example Electronics Co., Ltd."), "Example")
        self.assertEqual(discover.best_name({"names": {"gateway": "Linux"}, "vendor": "Example Audio, Inc."}), "Example Audio device")
        self.assertEqual(discover.guess_type({"names": {"gateway": "PS5-000000"}}), "console")
        self.assertTrue(discover.private_mac("02:00:00:00:00:01"))
        self.assertFalse(discover.private_mac("00:00:5e:00:53:01"))


class Login(unittest.TestCase):
    def fake(self, good):
        g, posts = gw.Gateway("x"), []

        def get(page, secure=False, data=None, timeout=0):
            self.assertTrue(secure)
            if data:
                posts.append(data)
                g.ok = data["hashpassword"] == gw.hashlib.md5((good + "ab12").encode()).hexdigest()
            if page == "login" or not getattr(g, "ok", False):
                return '<title>Login</title><input type="hidden" name="nonce" value="ab12" />'
            return "<title>x</title><h2>T</h2><table><tr><td>a</td><td>b</td></tr></table>"
        g.get = get
        return g, posts

    def test_good_code_never_sent_in_clear(self):
        g, posts = self.fake("s3cret")
        g.get_code = lambda: "s3cret"
        self.assertEqual(g.protected("ipalloc"), [{"title": "T", "rows": [["a", "b"]]}])
        self.assertNotIn("s3cret", str(posts))

    def test_bad_code_is_not_retried(self):
        g, posts = self.fake("right")
        for _ in range(3):
            self.assertRaises(gw.BadCode, g.login, "wrong")
        self.assertEqual(len(posts), 1)
        g.login("right")

    def test_missing_code_and_unknown_page(self):
        g, _ = self.fake("x")
        self.assertRaises(gw.NeedsCode, g.protected, "speed")
        self.assertRaises(ValueError, g.protected, "restart")


class Inventory(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "t.db")
        self.store.set_meta("baselined", "1")
        self.e = Engine(self.store, discover.Vendors("missing"))

    def tearDown(self):
        self.store.db.close()
        self.tmp.cleanup()

    def kinds(self):
        return [x["kind"] for x in self.store.events()][::-1]

    def test_life_of_a_device(self):
        a = "aa:bb:cc:00:00:01"
        self.e.observe(a, "10.0.0.5", seen=True)
        for _ in range(MISSES_BEFORE_OFFLINE):
            self.assertTrue(self.e.devices[a]["online"])
            self.e.missed(a)
        self.assertFalse(self.e.devices[a]["online"])
        self.e.observe(a, "10.0.0.6", seen=True)
        self.assertEqual(self.kinds(), ["new", "offline", "address", "online"])

    def test_address_moves_and_edits_persist(self):
        self.e.observe("a0:00:00:00:00:01", "10.0.0.5")
        self.e.edit("a0:00:00:00:00:01", {"name": " Den ", "known": True, "mac": "evil"})
        self.e.observe("a0:00:00:00:00:02", "10.0.0.5")
        saved = Store(Path(self.tmp.name) / "t.db")
        d = saved.devices()["a0:00:00:00:00:01"]
        saved.db.close()
        self.assertEqual((d["ip"], d["name"], d["known"], d["mac"]), (None, "Den", True, "a0:00:00:00:00:01"))

    def test_rates_skip_counter_reset(self):
        def page(rx):
            return f"<h2>IPv4 Statistics</h2><tr><th>Receive Bytes</th><td>{rx}</td></tr><tr><th>Transmit Bytes</th><td>0</td></tr>"
        for rx in (1000, 2000, 5):
            self.e.gateway.get = lambda *_a, **_k: page(rx)
            self.e.poll_broadband()
        self.assertEqual(len(self.store._run("SELECT * FROM samples WHERE key='wan_down' AND v<0")), 0)

    def test_csv_blocks_formulas(self):
        self.e.observe("a0:00:00:00:00:03", names={"gateway": "=cmd()"})
        self.assertIn("'=cmd()", netman.export_csv(self.e))

    def test_secret_round_trip(self):
        blob = winnet.protect("p@ss")
        self.assertNotIn(b"p@ss", blob)
        self.assertEqual(winnet.unprotect(blob), "p@ss")

    def test_http_guards(self):
        srv = netman.Server(("127.0.0.1", 0), None)
        port = srv.server_address[1]
        srv.RequestHandlerClass = netman.make_handler(self.e, port)
        threading.Thread(target=srv.serve_forever, daemon=True).start()

        def call(method, path, headers=None, body=None):
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            c.request(method, path, body, headers or {})
            r = c.getresponse()
            data = r.read()
            c.close()
            return r.status, data
        try:
            ok = {"X-Netman": "1"}
            self.assertEqual(call("GET", "/api/state")[0], 200)
            self.assertEqual(call("GET", "/api/state", {"Host": "evil.example"})[0], 403)
            self.assertEqual(call("POST", "/api/known_all", {}, "{}")[0], 403)
            self.assertEqual(call("POST", "/api/known_all", ok, "{}")[0], 200)
            self.assertEqual(call("POST", "/api/__init__", ok, "{}")[0], 404)
            self.assertEqual(call("GET", "/../data/netman.db")[0], 404)
            for name, body in (("open", {"host": "8.8.8.8", "what": "rdp"}), ("ping", {"host": "a & calc"}), ("scan", {"range": "8.8.8.8"})):
                status, data = call("POST", "/api/" + name, ok, json.dumps(body))
                self.assertEqual((status, "error" in json.loads(data)), (400, True), name)
        finally:
            srv.shutdown()
            srv.server_close()


if __name__ == "__main__":
    unittest.main()
