"""netman: a local network dashboard. Run `python netman.py`, then open http://127.0.0.1:8765"""
import argparse
import csv
import io
import ipaddress
import json
import logging
import os
import re
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from logging.handlers import RotatingFileHandler
from pathlib import Path

import discover
import gateway as gw
import winnet
from engine import Engine
from store import Store

HERE = Path(__file__).resolve().parent
DATA = HERE / "data"
STATIC = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
          "/style.css": ("style.css", "text/css"), "/icon.svg": ("icon.svg", "image/svg+xml")}
STARTUP = Path(os.environ.get("APPDATA", "")) / "Microsoft/Windows/Start Menu/Programs/Startup/netman.vbs"
log = logging.getLogger("netman")


def resolve(host):
    host = str(host or "").strip()
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", host):
        raise ValueError("Enter an IP address or host name")
    try:
        return socket.gethostbyname(host)
    except OSError:
        raise ValueError(f"No address found for {host}") from None


def lan_ip(host):
    ip = resolve(host)
    if not ipaddress.ip_address(ip).is_private:
        raise ValueError("This tool only works on private network addresses")
    return ip


class Api:
    def __init__(self, engine):
        self.e = engine

    # GET
    def state(self, q):
        return self.e.snapshot()

    def history(self, q):
        hours = min(720, max(1, int(q.get("hours", 24))))
        keys = [k for k in q.get("keys", "").split(",") if k][:6]
        return {k: self.e.store.series(k, hours) for k in keys}

    def events(self, q):
        return self.e.store.events(q.get("device"))

    def gateway_logs(self, q):
        return gw.parse_logs(self.e.gateway.get("logs"))[::-1]

    def gateway_page(self, q):
        return self.e.gateway.protected(q.get("name"))

    # POST
    def scan(self, b):
        return {"started": self.e.start_scan(b.get("range") or None)}

    def edit(self, b):
        self.e.edit(b["id"], b)
        return {}

    def known_all(self, b):
        for i in list(self.e.devices):
            self.e.edit(i, {"known": True})
        return {}

    def forget(self, b):
        self.e.forget(b["id"])
        return {}

    def ping(self, b):
        ip = resolve(b.get("host"))
        return {**winnet.ping(ip, 1500), "ip": ip}

    def hop(self, b):
        ip, ttl = resolve(b.get("host")), min(40, max(1, int(b.get("ttl", 1))))
        r = winnet.ping(ip, 1200, ttl)
        if not r["from"]:
            r = winnet.ping(ip, 1200, ttl)
        return {**r, "name": discover.rdns(r["from"]) if r["from"] else None, "target": ip}

    def dns(self, b):
        host = str(b.get("host", "")).strip()
        try:
            ipaddress.ip_address(host)
            return {"names": [n for n in [discover.rdns(host)] if n], "addresses": [host]}
        except ValueError:
            resolve(host)
            info = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
            return {"names": [host], "addresses": list(dict.fromkeys(x[4][0] for x in info))}

    def ports(self, b):
        ip, ports = lan_ip(b.get("host")), discover.parse_ports(b.get("ports"))
        t = time.time()
        found = discover.scan_ports(ip, ports)
        dev = next((d for d in list(self.e.devices.values()) if d["ip"] == ip), None)
        if dev:     # replace results for the ports just checked, keep the others
            keep = [p for p in dev["ports"] if p["port"] not in set(ports)]
            self.e.observe(dev["mac"], ip, ports=sorted(keep + found, key=lambda p: p["port"]),
                           ports_at=int(time.time()))
        return {"open": found, "checked": len(ports), "seconds": round(time.time() - t, 1)}

    def wake(self, b):
        if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}[:-]?){5}[0-9A-Fa-f]{2}", str(b.get("mac", ""))):
            raise ValueError("Enter a MAC address like 00:11:22:33:44:55")
        net = self.e.net.get("cidr")
        winnet.wake(b["mac"], str(ipaddress.ip_network(net).broadcast_address) if net else "255.255.255.255")
        return {}

    def open(self, b):
        ip = lan_ip(b.get("host"))
        cmd = {"rdp": ["mstsc.exe", "/v:" + ip], "smb": ["explorer.exe", "\\\\" + ip]}.get(b.get("what"))
        if not cmd:
            raise ValueError("Unknown action")
        subprocess.Popen(cmd)
        return {}

    def gateway_code(self, b):
        self.e.set_code(str(b.get("code") or "").strip())
        return {}


GET = {"state", "history", "events", "gateway_logs", "gateway_page"}
POST = {"scan", "edit", "known_all", "forget", "ping", "hop", "dns", "ports", "wake", "open", "gateway_code"}


def export_csv(engine):
    def safe(v):    # names come from other devices; stop spreadsheets running them as formulas
        v = "" if v is None else str(v)
        return "'" + v if v[:1] in "=+-@\t\r" and v else v
    out = io.StringIO()
    w = csv.writer(out)
    w.writerow(["Name", "Status", "IP", "MAC", "Type", "Vendor", "Model", "Connection", "Open ports",
                "Known", "First seen", "Last seen", "Notes"])

    def when(t):
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(t)) if t else ""
    for d in sorted(engine.snapshot()["devices"], key=lambda d: d["label"].lower()):
        c = d["conn"]
        w.writerow([safe(x) for x in (
            d["label"], "online" if d["online"] else "offline", d["ip"], d["mac"], d["kind"], d["vendor"],
            d.get("model"), f"Wi-Fi {c.get('band', '')}".strip() if c.get("kind") == "wifi" else
            "Ethernet" if c.get("kind") else "", " ".join(str(p["port"]) for p in d["ports"]),
            "yes" if d["known"] else "no", when(d["first_seen"]), when(d["last_seen"]), d["notes"])])
    return "\ufeff" + out.getvalue()


def make_handler(engine, port):
    api, hosts = Api(engine), {f"127.0.0.1:{port}", f"localhost:{port}"}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send(self, code, body, ctype="application/json", extra=()):
            if not isinstance(body, bytes):
                body = (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            for k, v in (("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(body))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"),
                         ("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'; base-uri 'none'"),
                         ("Referrer-Policy", "no-referrer"), *extra):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def call(self, name, arg):
            try:
                self.send(200, getattr(api, name)(arg))
            except gw.NeedsCode as e:
                self.send(401, {"error": str(e), "needs_code": True})
            except KeyError:
                self.send(404, {"error": "That device is no longer in the list"})
            except (ValueError, gw.BadCode) as e:
                self.send(400, {"error": str(e)})
            except OSError as e:
                self.send(502, {"error": f"No usable answer: {e}"})
            except Exception:
                log.exception("api %s", name)
                self.send(500, {"error": "Something went wrong. Details are in data/netman.log."})

        def allowed(self):
            # A web page elsewhere must not be able to reach this app through your browser:
            # the Host check stops DNS rebinding, the header check in do_POST stops forged posts.
            if self.headers.get("Host") in hosts:
                return True
            self.close_connection = True
            self.send(403, {"error": "Forbidden"})
            return False

        def do_GET(self):
            if not self.allowed():
                return
            u = urllib.parse.urlsplit(self.path)
            q = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
            name = u.path.removeprefix("/api/")
            if u.path in STATIC:
                f, ctype = STATIC[u.path]
                self.send(200, (HERE / "static" / f).read_bytes(), ctype)
            elif u.path == "/devices.csv":
                self.send(200, export_csv(engine), "text/csv",
                          [("Content-Disposition", 'attachment; filename="devices.csv"')])
            elif u.path.startswith("/api/") and name in GET:
                self.call(name, q)
            else:
                self.send(404, {"error": "Not found"})

        def do_POST(self):
            if not self.allowed():
                return
            size = int(self.headers.get("Content-Length") or 0)
            if self.headers.get("X-Netman") != "1" or not 0 <= size <= 65536:
                self.close_connection = True
                return self.send(403, {"error": "Forbidden"})
            name = self.path.removeprefix("/api/")
            try:
                body = json.loads(self.rfile.read(size) or b"{}")
                assert isinstance(body, dict)
            except (ValueError, AssertionError):
                return self.send(400, {"error": "Bad request"})
            if name not in POST:
                return self.send(404, {"error": "Not found"})
            self.call(name, body)
    return Handler


class Server(ThreadingHTTPServer):
    allow_reuse_address = False     # on Windows, reuse would let two copies share the port
    daemon_threads = True


def autostart(on):
    if on:
        exe = Path(sys.executable).with_name("pythonw.exe")
        STARTUP.write_text(f'CreateObject("WScript.Shell").Run """{exe}"" ""{HERE / "netman.py"}"" --no-browser", 0\n')
        print("netman will start in the background when you sign in to Windows.")
    else:
        STARTUP.unlink(missing_ok=True)
        print("netman will no longer start by itself.")


def main():
    p = argparse.ArgumentParser(description="Local network dashboard")
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--no-browser", action="store_true")
    p.add_argument("--data", type=Path, default=DATA, help="folder for the database and log")
    p.add_argument("--autostart", choices=["on", "off"], help="run in the background at sign-in")
    a = p.parse_args()
    if a.autostart:
        return autostart(a.autostart == "on")
    a.data.mkdir(exist_ok=True)
    handlers = [RotatingFileHandler(a.data / "netman.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8")]
    if sys.stderr:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(level=logging.INFO, handlers=handlers, format="%(asctime)s %(levelname)s %(message)s")
    url = f"http://127.0.0.1:{a.port}"
    engine = Engine(Store(a.data / "netman.db"), discover.Vendors(DATA / "manuf.gz"))
    try:
        server = Server(("127.0.0.1", a.port), make_handler(engine, a.port))
    except OSError:
        print(f"Port {a.port} is in use, so netman is probably already running. Opening {url}")
        return None if a.no_browser else webbrowser.open(url)
    engine.start()
    log.info("netman is running at %s (Ctrl+C to stop)", url)
    if not a.no_browser:
        threading.Timer(0.5, webbrowser.open, [url]).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        engine.stop.set()


if __name__ == "__main__":
    main()
