"""Finding out what a host is: mDNS, SSDP/UPnP, NetBIOS, reverse DNS, ports, vendor, type."""
import gzip
import html
import ipaddress
import json
import re
import socket
import struct
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

PORTS = {21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3",
         139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 515: "LPD", 548: "AFP",
         554: "RTSP", 631: "IPP", 1400: "Sonos", 1433: "SQL Server", 1883: "MQTT", 3000: "HTTP",
         3306: "MySQL", 3389: "RDP", 5000: "HTTP", 5001: "HTTPS", 5432: "PostgreSQL",
         5900: "VNC", 5985: "WinRM", 7000: "AirPlay", 8006: "Proxmox", 8008: "Cast",
         8009: "Cast", 8080: "HTTP", 8123: "Home Assistant", 8443: "HTTPS", 9000: "HTTP",
         9100: "Print", 32400: "Plex", 62078: "Apple sync"}
WEB = {80: "http", 443: "https", 3000: "http", 5000: "http", 5001: "https", 8006: "https",
       8080: "http", 8123: "http", 8443: "https", 9000: "http", 32400: "http"}

_opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def fetch(url, limit=200_000, timeout=3):
    with _opener.open(url, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "replace")


# --- vendor lookup -----------------------------------------------------------------------
class Vendors:
    def __init__(self, path):
        self.t = {}
        if Path(path).exists():
            with gzip.open(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    if line.startswith("#") or "\t" not in line:
                        continue
                    parts = [p.strip() for p in line.split("\t")]
                    pre, _, bits = parts[0].partition("/")
                    n = int(bits or 24) // 4
                    self.t[pre.replace(":", "").upper()[:n]] = parts[-1]

    def get(self, mac):
        if not mac or private_mac(mac):
            return None
        m = mac.replace(":", "").upper()
        return next((self.t[m[:n]] for n in (9, 7, 6) if m[:n] in self.t), None)


def private_mac(mac):
    """Locally administered address: phones and laptops randomise these per network."""
    return bool(mac) and bool(int(mac[:2], 16) & 2)


# --- DNS wire format (shared by mDNS and NetBIOS) ----------------------------------------
def _qname(name):
    return b"".join(bytes([len(p.encode())]) + p.encode() for p in name.split(".")) + b"\0"


def _name(d, i, depth=0):
    parts = []
    while True:
        n = d[i]
        if n == 0:
            return ".".join(parts), i + 1
        if n & 0xC0 == 0xC0:
            if depth > 10:
                raise ValueError("compression loop")
            tail, _ = _name(d, ((n & 0x3F) << 8) | d[i + 1], depth + 1)
            return ".".join(parts + [tail] if tail else parts), i + 2
        parts.append(d[i + 1:i + 1 + n].decode("utf-8", "replace"))
        i += 1 + n


def parse_dns(d):
    """[(name, type, value)] for PTR, SRV, TXT and A records. Malformed input gives []."""
    try:
        _, _, qd, an, ns, ar = struct.unpack_from(">6H", d)
        i, out = 12, []
        for _ in range(qd):
            i = _name(d, i)[1] + 4
        for _ in range(an + ns + ar):
            name, i = _name(d, i)
            typ, _, _, n = struct.unpack_from(">HHIH", d, i)
            i += 10
            if typ == 12:
                out.append((name, "PTR", _name(d, i)[0]))
            elif typ == 33:
                out.append((name, "SRV", _name(d, i + 6)[0]))
            elif typ == 1 and n == 4:
                out.append((name, "A", socket.inet_ntoa(d[i:i + 4])))
            elif typ == 16:
                txt, j = {}, i
                while j < i + n:
                    k, _, v = d[j + 1:j + 1 + d[j]].decode("utf-8", "replace").partition("=")
                    txt[k.lower()] = v
                    j += 1 + d[j]
                out.append((name, "TXT", txt))
            i += n
        return out
    except (IndexError, struct.error, ValueError, RecursionError):
        return []


MDNS_TYPES = ["_services._dns-sd._udp", "_googlecast._tcp", "_airplay._tcp", "_raop._tcp",
              "_sonos._tcp", "_androidtvremote2._tcp", "_ipp._tcp", "_printer._tcp", "_http._tcp",
              "_hap._tcp", "_smb._tcp", "_ssh._tcp", "_workstation._tcp", "_companion-link._tcp",
              "_device-info._tcp", "_spotify-connect._tcp", "_amzn-wplay._tcp", "_matter._tcp"]


def _msock(ip):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind((ip, 0))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(ip))
    s.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
    s.settimeout(0.25)
    return s


def mdns(my_ip, seconds=4):
    """{ip: {'name', 'model', 'host', 'services'}}"""
    found, asked = {}, set()
    with _msock(my_ip) as s:
        def ask(types):
            types = [t for t in types if t not in asked]
            asked.update(types)
            for k in range(0, len(types), 6):
                q = types[k:k + 6]
                s.sendto(struct.pack(">6H", 0, 0, len(q), 0, 0, 0) + b"".join(
                    _qname(t + ".local") + struct.pack(">HH", 12, 0x8001) for t in q),
                    ("224.0.0.251", 5353))
        ask(MDNS_TYPES)
        end = time.time() + seconds
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(9000)
            except OSError:
                continue
            recs = parse_dns(data)
            merge_mdns(found.setdefault(ip, {"services": []}), recs)
            ask([v.removesuffix(".local") for n, t, v in recs
                 if t == "PTR" and n.startswith("_services.") and v.endswith(".local")][:12])
    return found


def merge_mdns(dev, recs):
    for name, typ, val in recs:
        svc = re.search(r"(_[\w-]+\._(?:tcp|udp))\.local$", name)
        if typ == "PTR" and name.startswith("_services."):
            svc = re.search(r"(_[\w-]+\._(?:tcp|udp))\.local$", val)
        if svc and not svc[1].startswith("_dns-sd"):
            label = svc[1].split(".")[0][1:]
            if label not in dev["services"]:
                dev["services"].append(label)
        if typ == "TXT":
            if val.get("fn"):
                dev["name"] = val["fn"]
            for k in ("md", "ty", "model"):
                if val.get(k):
                    dev.setdefault("model", val[k])
        elif typ == "PTR" and re.match(r"_(airplay|androidtvremote2|ipp|companion-link)\.", name):
            dev.setdefault("name", val.split("._")[0])
        elif typ == "SRV":
            dev.setdefault("host", val.removesuffix(".local"))


def _tag(xml, tag):
    m = re.search(rf"<{tag}>\s*([^<]*?)\s*</{tag}>", xml)
    return html.unescape(m[1]) if m and m[1] else None


def ssdp(my_ip, seconds=3.5):
    """{ip: {'name', 'maker', 'model', 'software'}} from UPnP descriptions."""
    urls = {}
    with _msock(my_ip) as s:
        for st in ("ssdp:all", "upnp:rootdevice"):
            s.sendto(("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
                      f'MAN: "ssdp:discover"\r\nMX: 2\r\nST: {st}\r\n\r\n').encode(),
                     ("239.255.255.250", 1900))
        end = time.time() + seconds
        while time.time() < end:
            try:
                data, (ip, _) = s.recvfrom(9000)
            except OSError:
                continue
            m = re.search(rb"(?im)^location:\s*(\S+)", data)
            if m:
                url = m[1].decode("latin1")
                # Only follow a link back to the device that sent it.
                if url.startswith("http://") and urllib.parse.urlsplit(url).hostname == ip:
                    urls.setdefault(ip, [])
                    if url not in urls[ip] and len(urls[ip]) < 3:
                        urls[ip].append(url)

    def describe(item):
        info = {}
        for url in item[1]:
            try:
                x = fetch(url)
            except (OSError, ValueError):
                continue
            for key, tag in (("name", "friendlyName"), ("maker", "manufacturer"),
                             ("model", "modelName"), ("software", "softwareVersion")):
                if _tag(x, tag):
                    info.setdefault(key, _tag(x, tag))
        return item[0], info
    with ThreadPoolExecutor(8) as ex:
        return dict(ex.map(describe, urls.items()))


def netbios(ip, timeout=1):
    """Windows computer name through an NBSTAT query."""
    q = struct.pack(">6H", 0x4E4D, 0, 1, 0, 0, 0) + b"\x20CK" + b"A" * 30 + b"\0\0\x21\0\x01"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        try:
            s.sendto(q, (ip, 137))
            d = s.recvfrom(2048)[0]
            for k in range(d[56]):
                raw = d[57 + 18 * k:75 + 18 * k]
                if raw[15] == 0 and not raw[16] & 0x80:
                    return raw[:15].decode("ascii", "replace").strip() or None
        except (OSError, IndexError):
            pass
    return None


def rdns(ip):
    try:
        name = socket.gethostbyaddr(ip)[0]
        return None if name == ip or name.endswith("docker.internal") else re.sub(r"\.(attlocal\.net|lan|local|home)$", "", name)
    except OSError:
        return None


def probe(ip, port, timeout=0.6):
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False


def port_info(ip, port):
    info = {"port": port, "name": PORTS.get(port, "")}
    if port in WEB:
        info["url"] = f"{WEB[port]}://{ip}" + ("" if port in (80, 443) else f":{port}")
        if WEB[port] == "http":
            try:
                m = re.search(r"(?is)<title[^>]*>(.*?)</title>", fetch(info["url"], 40_000, 2))
                if m:
                    info["title"] = " ".join(html.unescape(m[1]).split())[:80]
            except (OSError, ValueError):
                pass
    return info


def scan_ports(ip, ports, timeout=0.6):
    with ThreadPoolExecutor(min(200, max(1, len(ports)))) as ex:
        hits = [p for p, up in zip(ports, ex.map(lambda p: probe(ip, p, timeout), ports)) if up]
    if not hits:
        return []
    with ThreadPoolExecutor(8) as ex:
        return list(ex.map(lambda p: port_info(ip, p), hits))


def parse_ports(spec, most=10_000):
    if not spec or spec == "common":
        return sorted(PORTS)
    out = set()
    for part in spec.replace(" ", "").split(","):
        m = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not m:
            raise ValueError(f"Can't read port range '{part}'. Try 1-1024 or 80,443.")
        a, b = int(m[1]), int(m[2] or m[1])
        if not 1 <= a <= b <= 65535:
            raise ValueError("Ports run from 1 to 65535")
        out.update(range(a, b + 1))
    if len(out) > most:
        raise ValueError(f"That is {len(out):,} ports; the limit is {most:,} per scan")
    return sorted(out)


def parse_range(spec, most=4096):
    """'192.168.1.0/24', '192.168.1.1-50', '192.168.1.1-192.168.1.50', comma separated."""
    out = []
    for part in spec.replace(" ", "").split(","):
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                lo = ipaddress.IPv4Address(a)
                hi = ipaddress.IPv4Address(b if "." in b else a.rsplit(".", 1)[0] + "." + b)
                size, ips = int(hi) - int(lo) + 1, (str(ipaddress.IPv4Address(n))
                                                    for n in range(int(lo), int(hi) + 1))
            else:
                net = ipaddress.IPv4Network(part, strict=False)
                size, ips = net.num_addresses, (str(x) for x in net.hosts())
        except ValueError:
            raise ValueError(f"Can't read range '{part}'. Try 192.168.1.0/24 or 192.168.1.1-50.") from None
        if size < 1 or size + len(out) > most:
            raise ValueError(f"A scan covers 1 to {most:,} addresses")
        out.extend(ips)
    if not all(ipaddress.ip_address(x).is_private for x in out):
        raise ValueError("Scans are limited to private network addresses")
    return list(dict.fromkeys(out))


def cast_info(ip):
    try:
        j = json.loads(fetch(f"http://{ip}:8008/setup/eureka_info", timeout=2))
        return {k: v for k, v in (("name", j.get("name")), ("model", j.get("model_name"))) if v}
    except (OSError, ValueError, AttributeError):
        return {}


TYPE_RULES = [
    ("console", r"nintendo|playstation|\bps[345]\b|ps[45]-|xbox"),
    ("tv", r"\btv\b|smarttv|androidtv|chromecast|roku|bravia|webos|fire ?stick|apple ?tv|googlecast"),
    ("speaker", r"sonos|bose|\becho\b|homepod|google home|nest mini"),
    ("printer", r"printer|_?ipp\b|epson|canon|brother|laserjet|officejet|\bpdl\b"),
    ("phone", r"iphone|pixel|galaxy|android|\bphone\b|-[as]\d\d\b|oneplus"),
    ("tablet", r"ipad|tablet|kindle"),
    ("camera", r"camera|\bcam\b|wyze|arlo|reolink|hikvision|dahua|\bring\b|doorbell"),
    ("storage", r"synology|qnap|\bnas\b|truenas"),
    ("computer", r"desktop-|laptop-|macbook|imac|windows|workstation|\bserver\b|thinkpad"),
    ("smart home", r"tuya|espressif|shelly|philips hue|signify|wiz|kasa|tp-link smart|ecobee|"
                   r"\bnest\b|smartthings|belkin|wemo|_?hap\b|matter|irobot|roomba"),
]


def guess_type(d):
    names = d.get("names", {})
    text = " ".join(str(x) for x in [*names.values(), d.get("model"), d.get("maker"),
                                     d.get("vendor"), *d.get("services", [])] if x).lower()
    for kind, pattern in TYPE_RULES:
        if re.search(pattern, text):
            return kind
    ports = {p["port"] for p in d.get("ports", [])}
    if 9100 in ports or 515 in ports:
        return "printer"
    if ports & {3389, 445, 139, 5985}:
        return "computer"
    return "unknown"


_GENERIC = re.compile(r"^(linux|android device|unknown.*|wlan\d|localhost|"
                      r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f-]{22,})$", re.I)


_CORP = re.compile(r"[\s,.]+(co|ltd|inc|llc|corp|corporation|corporate|limited|gmbh|company|private limited|"
                   r"technology|technologies|electronics|india)\.?,?$", re.I)


def short_vendor(v):
    """'Example Electronics Co., Ltd.' -> 'Example'"""
    v = v.strip(" .,")
    while _CORP.search(v):
        v = _CORP.sub("", v).strip(" .,")
    return v


def best_name(d):
    n = d.get("names", {})
    if d.get("name"):
        return d["name"]
    for k in ("mdns", "upnp", "netbios", "gateway", "dns"):
        if n.get(k) and not _GENERIC.match(n[k]):
            return n[k]
    if d.get("model"):
        return d["model"]
    if d.get("vendor"):
        return short_vendor(d["vendor"]) + " device"
    if n.get("gateway") and len(n["gateway"]) < 30:
        return n["gateway"]
    return "Unidentified device"
