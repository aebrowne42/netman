"""Reads an AT&T BGW320 gateway through its own web pages.

Most status pages need no login. The rest need the Device Access Code printed on the box.
Nothing here changes a router setting: apart from the login form, every request is a GET.
"""
import hashlib
import html
import http.cookiejar
import re
import ssl
import threading
import urllib.parse
import urllib.request

PROTECTED = {"ipalloc": "IP allocation", "nattable": "NAT sessions", "speed": "Speed test"}


class NeedsCode(Exception):
    pass


class BadCode(Exception):
    pass


def _text(s):
    s = re.sub(r"(?is)<select.*?</select>", lambda m: " ".join(
        re.findall(r"(?is)<option[^>]*\bselected\b[^>]*>([^<]*)", m[0])), s)
    s = re.sub(r"(?i)<input[^>]*type=[\"']?(?:hidden|submit|password)[^>]*>", "", s)
    s = re.sub(r"(?i)<input[^>]*value=\"([^\"]*)\"[^>]*>", r" \1 ", s)
    s = re.sub(r"(?i)<img[^>]*alt=\"([^\"]*)\"[^>]*>", r"[\1]", s)
    s = re.sub(r"(?i)<br\s*/?>", "\n", s)
    s = html.unescape(re.sub(r"<[^>]*>", " ", s)).replace("\xa0", " ")
    return "\n".join(x for x in (" ".join(l.split()) for l in s.split("\n")) if x)


def parse(page):
    """[(heading, [[cell, ...], ...])], stopping at the page's help text."""
    page = re.sub(r"(?is)<(script|style).*?</\1>|<!--.*?-->", "", page)
    start = page.find('id="content-sub"')
    page = page[page.find(">", start) + 1:] if start >= 0 else page
    out = []
    for chunk in re.split(r"(?i)<h[1-4][^>]*>", page)[1:]:
        head, _, body = re.sub(r"(?i)</h[1-4]>", "\0", chunk, count=1).partition("\0")
        if _text(head) == "Help":
            break
        rows = []
        for tr in re.split(r"(?i)<tr\b[^>]*>", body)[1:]:
            tr = re.split(r"(?i)</table", tr)[0]
            rows.append([_text(c) for c in re.split(r"(?i)<t[hd]\b[^>]*>", tr)[1:]])
        out.append((_text(head).replace("\n", " "), [r for r in rows if any(r)]))
    return out


def kv(sections):
    return {h: {r[0]: r[1].replace("\n", " ") for r in rows if len(r) == 2} for h, rows in sections}


def num(s):
    m = re.search(r"-?\d+", s or "")
    return int(m[0]) if m else None


def parse_devices(page):
    out, d, addr = [], None, None
    for _, rows in parse(page):
        for r in rows:
            key, val = r[0], (r[1] if len(r) > 1 else "")
            flat = val.replace("\n", " ")
            if key == "MAC Address":
                d, addr = {"mac": flat.lower(), "ip": None, "name": None, "ipv6": [], "conn": {}}, None
                out.append(d)
            elif d is None:
                continue
            elif key == "IPv4 Address / Name":
                ip, _, name = flat.partition("/")
                d["ip"], d["name"] = ip.strip() or None, name.strip() or None
            elif key == "Name":
                d["name"] = flat or None
            elif key == "Last Activity":
                d["last"] = flat
            elif key == "Status":
                d["on"] = flat == "on"
            elif key == "Allocation":
                d["alloc"] = flat
            elif key == "Connection Type":
                lines = val.split("\n")
                c = d["conn"]
                if lines[0].startswith("Wi-Fi"):
                    c["kind"] = "wifi"
                    for l in lines[1:]:
                        if "GHz" in l:
                            c["band"] = re.sub(r"\s*Radio.*", "", l)
                        elif l.startswith("Type:"):
                            c["guest"] = "Guest" in l
                        elif l.startswith("Name:"):
                            c["ssid"] = l[5:].strip()
                elif lines[0]:
                    c["kind"] = "ethernet"
                    m = re.search(r"LAN-(\d)", val)
                    c["port"] = int(m[1]) if m else None
            elif key == "Connection Speed" and flat:
                d["conn"]["speed"] = num(flat)
            elif key == "IPv6 Address" and flat:
                d["ipv6"].append(flat)
    return out


def parse_broadband(page):
    s = kv(parse(page))
    p, st = s.get("Primary Broadband", {}), s.get("IPv4 Statistics", {})
    link, v6, pon = s.get("Ethernet Status", {}), s.get("IPv6", {}), s.get("GPON Status", {})
    return {"up": p.get("Broadband Connection") == "Up", "source": p.get("Broadband Connection Source"),
            "ip": p.get("Broadband IPv4 Address"), "isp_gateway": p.get("Gateway IPv4 Address"),
            "dns": [x for x in (p.get("Primary DNS"), p.get("Secondary DNS")) if x],
            "mtu": num(p.get("MTU")), "link_mbps": num(link.get("Current Speed (Mbps)")),
            "ipv6": v6.get("Global Unicast IPv6 Address"), "pon": pon.get("PON Link Status"),
            "rx": num(st.get("Receive Bytes")), "tx": num(st.get("Transmit Bytes")),
            "errors": sum(num(st.get(k)) or 0 for k in ("Receive Errors", "Transmit Errors")),
            "drops": sum(num(st.get(k)) or 0 for k in ("Receive Drops", "Transmit Drops"))}


def parse_fiber(page):
    out = {}
    units = {"Temperature": ("temp", 1, "°C"), "Rx Power": ("rx", 10, "dBm"), "Tx Power": ("tx", 10, "dBm")}
    for head, rows in parse(page):
        m = re.match(r"(.+?) Currently (-?\d+)", head)
        if m and m[1] in units:
            key, div, unit = units[m[1]]
            lim = {r[0].lower(): [int(x) / div for x in re.findall(r"Threshold (-?\d+)", " ".join(r))]
                   for r in rows if r[0] in ("Alarm", "Warning")}
            out[key] = {"value": int(m[2]) / div, "unit": unit, **lim}
        for r in rows:
            if len(r) == 2 and r[0] == "Wave Length":
                out["wavelength"] = r[1]
            if len(r) == 2 and r[0] == "Vendor PN":
                out["module"] = r[1]
    return out


def parse_lan(page):
    secs = parse(page)
    s = kv(secs)
    out = {"clients": {}, "radios": [], "ports": []}
    for d in s.values():
        if "DHCPv4 Start Address" in d:
            out["dhcp"] = {"start": d["DHCPv4 Start Address"], "end": d.get("DHCPv4 End Address"),
                           "free": num(d.get("DHCP Leases Available")),
                           "used": num(d.get("DHCP Leases Allocated"))}
    for head, rows in secs:
        if head == "Wi-Fi Client Connection Statistics":
            for r in rows:
                if len(r) >= 12 and re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", r[0].lower()):
                    out["clients"][r[0].lower()] = {
                        "rssi": num(r[9]), "to_device": num(r[6]), "from_device": num(r[7]),
                        "tx_errors": num(r[8]), "disconnects": num(r[10])}
        elif head == "Wi-Fi Status":
            t = {}
            for r in rows:
                t.setdefault(r[0], r[1:])
            for i, band in enumerate(("2.4 GHz", "5 GHz")):
                def at(k):
                    v = t.get(k, [])
                    return v[i] if i < len(v) else None
                out["radios"].append({"band": band, "status": at("Wi-Fi Radio Status"), "mode": at("Mode"),
                                      "width": at("Current Bandwidth"), "channel": at("Current Radio Channel"),
                                      "ssid": at("Network Name (SSID)"), "security": at("Security")})
        elif head == "LAN Ethernet Statistics":
            t = {r[0]: r[1:] for r in rows}
            for i, state in enumerate(t.get("State", [])):
                def cell(k):
                    v = t.get(k, [])
                    return num(v[i]) if i < len(v) else None
                out["ports"].append({"port": i + 1, "up": state == "up",
                                     "mbps": (cell("Transmit Speed") or 0) // 1_000_000,
                                     "errors": (cell("Transmit Errors") or 0) + (cell("Receive Errors") or 0),
                                     "drops": (cell("Transmit Dropped") or 0) + (cell("Receive Dropped") or 0)})
    return out


def parse_sysinfo(page):
    d = kv(parse(page)).get("System Information", {})
    up = [int(x) for x in d.get("Time Since Last Reboot", "").split(":") if x.isdigit()]
    return {"maker": d.get("Manufacturer"), "model": d.get("Model Number"), "serial": d.get("Serial Number"),
            "firmware": d.get("Software Version"), "hardware": d.get("Hardware Version"),
            "uptime": up[0] * 86400 + up[1] * 3600 + up[2] * 60 + up[3] if len(up) == 4 else None}


def parse_logs(page):
    return [dict(zip(("time", "src", "dst", "proto", "reason"), r[1:]))
            for _, rows in parse(page) for r in rows if len(r) == 6 and r[0].isdigit()]


class Gateway:
    def __init__(self, host, get_code=lambda: None):
        self.host, self.get_code = host, get_code
        self.jar = http.cookiejar.CookieJar()
        # The gateway's certificate is self-signed, so it can't be verified. HTTPS still keeps
        # the login off the wire in the clear.
        ctx = ssl.create_default_context()
        ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE
        self.open = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx),
            urllib.request.HTTPCookieProcessor(self.jar)).open
        self.login_lock, self.rejected = threading.Lock(), None

    def get(self, page, secure=False, data=None, timeout=30):
        url = f"http{'s' if secure else ''}://{self.host}/cgi-bin/{page}.ha"
        body = urllib.parse.urlencode(data).encode() if data else None
        with self.open(url, body, timeout=timeout) as r:
            return r.read(3_000_000).decode("cp1252", "replace")

    @staticmethod
    def is_login(page):
        m = re.search(r"(?i)<title>\s*([^<]*?)\s*</title>", page)
        return bool(m) and m[1] == "Login"

    def login(self, code):
        """Raises BadCode if refused. Never retries a refused code, so it can't cause a lockout."""
        with self.login_lock:
            if code == self.rejected:
                raise BadCode("The gateway already refused this access code")
            nonce = None
            for _ in range(2):   # the first visit only sets the session cookie
                m = re.search(r'name="nonce" value="([0-9a-f]+)"', self.get("login", True))
                if m:
                    nonce = m[1]
            if not nonce:
                raise OSError("The gateway did not offer a login form")
            page = self.get("login", True, {
                "nonce": nonce, "password": "*" * len(code), "Continue": "Continue",
                "hashpassword": hashlib.md5((code + nonce).encode()).hexdigest()})
            if self.is_login(page) and self.is_login(self.get("ipalloc", True)):
                self.rejected = code
                raise BadCode("The gateway refused that access code")
            self.rejected = None

    def protected(self, name):
        if name not in PROTECTED:
            raise ValueError("Unknown gateway page")
        page = self.get(name, True)
        if self.is_login(page):
            code = self.get_code()
            if not code:
                raise NeedsCode("Add the Device Access Code to read this page")
            self.login(code)
            page = self.get(name, True)
            if self.is_login(page):
                raise OSError("Signed in, but the gateway still asked for the access code")
        return [{"title": h, "rows": rows[:500]} for h, rows in parse(page) if rows]
