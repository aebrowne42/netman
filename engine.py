"""Keeps the device inventory current: scans, presence checks and gateway polling."""
import copy
import ipaddress
import logging
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import discover
import gateway as gw
import winnet

log = logging.getLogger("netman")
INTERNET = "1.1.1.1"
QUICK_PORTS = [21, 22, 23, 80, 139, 443, 445, 554, 631, 1400, 3389, 5000, 5900, 7000,
               8008, 8080, 8123, 8443, 9100, 32400]
MISSES_BEFORE_OFFLINE = 3
SWEEP_EVERY = 1800


class Engine:
    def __init__(self, store, vendors):
        self.store, self.vendors = store, vendors
        self.lock = threading.RLock()
        self.devices = store.devices()
        self.net = winnet.primary() or {}
        self.gateway = gw.Gateway(self.net.get("gateway", "192.168.1.254"), self.code)
        self.gw = {"reachable": None}
        self.rates = {"down": None, "up": None}
        self.latency = {"gateway": None, "internet": None}
        self.scan = {"running": False, "phase": "", "done": 0, "total": 0, "finished": None, "error": None}
        self.last_counters = None
        self.stop = threading.Event()

    # --- credentials -----------------------------------------------------------------
    def code(self):
        blob = self.store.meta("gateway_code")
        try:
            return winnet.unprotect(blob) if blob else None
        except OSError:
            return None

    def set_code(self, code):
        if code:
            self.gateway.login(code)          # only store a code that works
            self.store.set_meta("gateway_code", winnet.protect(code))
        else:
            self.store.set_meta("gateway_code", None)
            self.gateway.jar.clear()

    # --- inventory -------------------------------------------------------------------
    def observe(self, mac, ip=None, seen=False, names=None, **fields):
        """Merge what one source knows about a device. `seen` means it answered just now."""
        now, dev = int(time.time()), mac or f"ip:{ip}"
        with self.lock:
            d = self.devices.get(dev)
            if d is None:
                d = self.devices[dev] = {
                    "id": dev, "mac": mac, "ip": None, "name": "", "type": "", "notes": "", "known": False,
                    "vendor": self.vendors.get(mac), "private_mac": discover.private_mac(mac), "names": {},
                    "services": [], "ports": [], "conn": {}, "ipv6": [], "online": False, "misses": 0,
                    "ms": None, "first_seen": now, "last_seen": None}
                if self.store.meta("baselined"):
                    self.store.event(dev, "new", ip or "")
            before = copy.deepcopy(d)
            if ip and ip != d["ip"]:
                if d["ip"]:
                    self.store.event(dev, "address", f"{d['ip']} → {ip}")
                for other in self.devices.values():     # a DHCP address has one holder
                    if other is not d and other["ip"] == ip:
                        other["ip"] = None
                        self.store.save(other)
                d["ip"] = ip
            d["names"].update({k: v for k, v in (names or {}).items() if v})
            for k, v in fields.items():
                if k == "conn":
                    d["conn"].update(v)
                elif k == "services":
                    d["services"] = sorted(set(d["services"]) | set(v))
                elif v is not None:
                    d[k] = v
            if seen:
                d["misses"], d["last_seen"] = 0, now
                if not d["online"]:
                    d["online"] = True
                    if before["last_seen"] and self.store.meta("baselined"):
                        self.store.event(dev, "online")
            if d != before or before["first_seen"] == now:
                self.store.save(d)
            return d

    def missed(self, dev):
        with self.lock:
            d = self.devices.get(dev)
            if not d or not d["online"]:
                return
            d["misses"] += 1
            if d["misses"] >= MISSES_BEFORE_OFFLINE:
                d["online"], d["ms"] = False, None
                self.store.event(dev, "offline")
            self.store.save(d)

    def edit(self, dev, changes):
        with self.lock:
            d = self.devices[dev]
            for k in ("name", "type", "notes"):
                if k in changes:
                    d[k] = str(changes[k]).strip()[:2000 if k == "notes" else 80]
            if "known" in changes:
                d["known"] = bool(changes["known"])
            self.store.save(d)

    def forget(self, dev):
        with self.lock:
            self.devices.pop(dev, None)
            self.store.forget(dev)

    def snapshot(self):
        with self.lock:
            out = []
            for d in self.devices.values():
                v = copy.deepcopy(d)
                v["label"], v["kind"] = discover.best_name(d), d["type"] or discover.guess_type(d)
                if d["ip"] and d["ip"] == self.net.get("gateway"):
                    v["kind"] = d["type"] or "router"
                v["self"] = d["ip"] is not None and d["ip"] == self.net.get("ip")
                out.append(v)
            return {"devices": out, "net": self.net, "gateway": copy.deepcopy(self.gw),
                    "rates": self.rates, "latency": self.latency, "scan": dict(self.scan),
                    "has_code": bool(self.store.meta("gateway_code")), "now": int(time.time())}

    # --- scanning --------------------------------------------------------------------
    def start_scan(self, spec=None, ports=True):
        targets = discover.parse_range(spec or self.net["cidr"])
        with self.lock:
            if self.scan["running"]:
                return False
            self.scan.update(running=True, phase="Finding devices", done=0, total=len(targets), error=None)
        threading.Thread(target=self._scan, args=(targets, ports), daemon=True).start()
        return True

    def _check(self, ip):
        """(ip, mac, ms) if something is there, else None."""
        onlink = "cidr" in self.net and ipaddress.ip_address(ip) in ipaddress.ip_network(self.net["cidr"])
        mac = self.net["mac"] if ip == self.net.get("ip") else winnet.arp(ip) if onlink else None
        if onlink and not mac:
            return None
        r = winnet.ping(ip, 800)
        return (ip, mac, r["ms"] if r["ok"] else None) if mac or r["ok"] else None

    def _scan(self, targets, ports):
        try:
            found = []

            def step(ip):
                hit = self._check(ip)
                with self.lock:
                    self.scan["done"] += 1
                    if hit:
                        found.append(hit)
                if hit:
                    self.observe(hit[1], hit[0], seen=True, ms=hit[2])
            with ThreadPoolExecutor(4) as side, ThreadPoolExecutor(96) as ex:
                names = side.submit(discover.mdns, self.net["ip"])
                upnp = side.submit(discover.ssdp, self.net["ip"])
                gwlist = side.submit(self.poll_devices)
                list(ex.map(step, targets))
                self.scan.update(phase="Identifying devices", done=0, total=len(found))
                by_ip = {ip: mac for ip, mac, _ in found}
                for ip, i in names.result().items():
                    if ip in by_ip:
                        self.observe(by_ip[ip], ip, names={"mdns": i.get("name"), "host": i.get("host")},
                                     model=i.get("model"), services=i["services"])
                for ip, i in upnp.result().items():
                    if ip in by_ip:
                        name = i.get("name")
                        if name and (ip in name or "RINCON" in name):   # Sonos puts its address here
                            name = i.get("model")
                        self.observe(by_ip[ip], ip, names={"upnp": name}, maker=i.get("maker"),
                                     model=i.get("model"), software=i.get("software"))
                gwlist.result()

            def identify(hit):
                ip, mac, _ = hit
                info = {"names": {"netbios": discover.netbios(ip), "dns": discover.rdns(ip)}}
                if ports:
                    info["ports"] = discover.scan_ports(ip, QUICK_PORTS)
                    info["ports_at"] = int(time.time())
                    if any(p["port"] == 8008 for p in info["ports"]):
                        cast = discover.cast_info(ip)
                        if cast.get("name"):
                            info["names"]["mdns"] = cast["name"]
                        info["model"] = cast.get("model")
                self.observe(mac, ip, **info)
                with self.lock:
                    self.scan["done"] += 1
            with ThreadPoolExecutor(8) as ex:
                list(ex.map(identify, found))
            self._label_gateway()
            self.store.set_meta("baselined", "1")
        except Exception as e:
            log.exception("scan failed")
            self.scan["error"] = str(e)
        finally:
            self.scan.update(running=False, phase="", finished=int(time.time()))

    # --- gateway polling -------------------------------------------------------------
    def poll_devices(self):
        try:
            found = gw.parse_devices(self.gateway.get("devices"))
        except OSError as e:
            log.warning("gateway device list: %s", e)
            return
        for g in found:
            wifi_on = bool(g.get("on")) and g["conn"].get("kind") == "wifi"
            d = self.devices.get(g["mac"])
            # The gateway keeps the old address of an absent device, so only trust it when "on".
            ip = g["ip"] if g.get("on") or not d else None
            if ip and not g.get("on") and any(x["ip"] == ip for x in list(self.devices.values())):
                ip = None
            self.observe(g["mac"], ip, seen=wifi_on, names={"gateway": g["name"]}, conn=g["conn"],
                         ipv6=g["ipv6"], alloc=g.get("alloc"), gw_on=bool(g.get("on")), gw_last=g.get("last"))

    def poll_broadband(self):
        b = gw.parse_broadband(self.gateway.get("broadbandstatistics"))
        now = time.time()
        if b["rx"] is not None and b["tx"] is not None:
            if self.last_counters:
                t, rx, tx = self.last_counters
                dt = now - t
                if b["rx"] >= rx and b["tx"] >= tx and 0 < dt < 300:    # skip counter resets
                    self.rates = {"down": (b["rx"] - rx) * 8 / dt, "up": (b["tx"] - tx) * 8 / dt}
                    self.store.sample({"wan_down": self.rates["down"], "wan_up": self.rates["up"]})
            self.last_counters = (now, b["rx"], b["tx"])
        was = self.gw.get("wan", {}).get("up")
        if was is not None and was != b["up"]:
            self.store.event("", "wan_up" if b["up"] else "wan_down")
        self.gw["wan"] = b

    def poll_lan(self):
        lan = gw.parse_lan(self.gateway.get("lanstatistics", timeout=60))
        clients = lan.pop("clients")
        self.gw["lan"] = lan
        for mac, c in clients.items():
            if mac in self.devices:
                self.observe(mac, conn=c)
        self.store.sample({"rssi:" + m: c["rssi"] for m, c in clients.items()})

    def poll_fiber(self):
        self.gw["fiber"] = gw.parse_fiber(self.gateway.get("fiberstat"))

    def poll_system(self):
        s = self.gw["system"] = gw.parse_sysinfo(self.gateway.get("sysinfo"))
        self._label_gateway()

    def _label_gateway(self):
        s, ip = self.gw.get("system"), self.net.get("gateway")
        me = next((d for d in list(self.devices.values()) if d["ip"] and d["ip"] == ip), None)
        if me and s and s["model"]:
            self.observe(me["mac"], names={"mdns": f"AT&T gateway {s['model']}"}, model=s["model"], maker=s["maker"])

    # --- presence --------------------------------------------------------------------
    def presence(self):
        with self.lock:
            # Offline devices are re-checked too: this is how a returning one is noticed.
            known = [(d["id"], d["mac"], d["ip"]) for d in self.devices.values() if d["ip"]]

        def check(item):
            dev, mac, ip = item
            hit = self._check(ip)
            if hit and hit[1] and hit[1] != mac:        # the address moved to another device
                self.observe(hit[1], ip, seen=True, ms=hit[2])
                self.missed(dev)
            elif hit:
                self.observe(mac, ip, seen=True)
                with self.lock:
                    self.devices[dev]["ms"] = hit[2]
                return "ms:" + dev, hit[2]
            else:
                d = self.devices.get(dev, {})
                if not (d.get("gw_on") and d.get("conn", {}).get("kind") == "wifi"):
                    self.missed(dev)
            return None
        with ThreadPoolExecutor(32) as ex:
            samples = dict(x for x in ex.map(check, known) if x)
        # Devices with no address can't be probed; the gateway already said they are gone.
        for d in list(self.devices.values()):
            if d["online"] and not d["ip"]:
                self.missed(d["id"])
        g = winnet.ping(self.net["gateway"], 1000) if self.net else {"ms": None}
        i = winnet.ping(INTERNET, 1500)
        self.latency = {"gateway": g["ms"], "internet": i["ms"]}
        self.store.sample({**samples, "lat_gateway": g["ms"], "lat_internet": i["ms"]})

    # --- background loops ------------------------------------------------------------
    def _loop(self, fn, every, is_gateway=False):
        while not self.stop.is_set():
            t = time.time()
            try:
                fn()
                if is_gateway:
                    self.gw["reachable"], self.gw["checked"] = True, int(time.time())
            except Exception as e:
                log.warning("%s: %s", fn.__name__, e)
                if is_gateway and fn == self.poll_broadband:
                    self.gw["reachable"] = False
                    self.rates, self.last_counters = {"down": None, "up": None}, None
            self.stop.wait(max(5, every - (time.time() - t)))

    def _sweep(self):
        self.net = winnet.primary() or self.net
        if self.net:
            self.gateway.host = self.net["gateway"]
            # Port checks run on the first scan and on ones you start, not on background sweeps.
            self.start_scan(ports=not self.store.meta("baselined"))
        self.store.prune()

    def start(self):
        for args in ((self._sweep, SWEEP_EVERY), (self.presence, 60), (self.poll_broadband, 30, True),
                     (self.poll_devices, 60), (self.poll_lan, 300), (self.poll_fiber, 300),
                     (self.poll_system, 600)):
            threading.Thread(target=self._loop, args=args, daemon=True).start()
