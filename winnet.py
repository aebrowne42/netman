"""Thin ctypes wrappers over Windows networking calls. No admin rights needed."""
import ctypes as C
import ipaddress
import socket
import struct
import time
from ctypes import wintypes as W

_ip = C.WinDLL("iphlpapi")
_crypt = C.WinDLL("crypt32")
_k32 = C.WinDLL("kernel32")


class _AddrString(C.Structure):
    pass


_AddrString._fields_ = [("Next", C.POINTER(_AddrString)), ("Ip", C.c_char * 16),
                        ("Mask", C.c_char * 16), ("Context", W.DWORD)]


class _Adapter(C.Structure):
    pass


_Adapter._fields_ = [
    ("Next", C.POINTER(_Adapter)), ("ComboIndex", W.DWORD), ("AdapterName", C.c_char * 260),
    ("Description", C.c_char * 132), ("AddressLength", C.c_uint), ("Address", C.c_ubyte * 8),
    ("Index", W.DWORD), ("Type", C.c_uint), ("DhcpEnabled", C.c_uint),
    ("CurrentIp", C.POINTER(_AddrString)), ("IpList", _AddrString), ("GatewayList", _AddrString),
    ("DhcpServer", _AddrString), ("HaveWins", W.BOOL), ("Wins1", _AddrString),
    ("Wins2", _AddrString), ("LeaseObtained", C.c_int64), ("LeaseExpires", C.c_int64)]


class _Opts(C.Structure):
    _fields_ = [("Ttl", C.c_ubyte), ("Tos", C.c_ubyte), ("Flags", C.c_ubyte),
                ("Size", C.c_ubyte), ("Data", C.c_void_p)]


class _Echo(C.Structure):
    _fields_ = [("Address", C.c_uint32), ("Status", C.c_uint32), ("Rtt", C.c_uint32),
                ("DataSize", C.c_uint16), ("Reserved", C.c_uint16), ("Data", C.c_void_p),
                ("Options", _Opts)]


_ip.IcmpCreateFile.restype = W.HANDLE
_ip.IcmpCloseHandle.argtypes = [W.HANDLE]
_ip.IcmpSendEcho.argtypes = [W.HANDLE, C.c_uint32, C.c_void_p, C.c_uint16, C.POINTER(_Opts),
                             C.c_void_p, W.DWORD, W.DWORD]
_ip.SendARP.argtypes = [C.c_uint32, C.c_uint32, C.c_void_p, C.POINTER(C.c_ulong)]


def _u32(ip):
    return struct.unpack("<I", socket.inet_aton(ip))[0]


def fmt_mac(raw):
    return ":".join("%02x" % b for b in raw)


def adapters():
    """IPv4 adapters that have a default gateway."""
    size = W.ULONG(0)
    _ip.GetAdaptersInfo(None, C.byref(size))
    if not size.value:
        return []
    buf = C.create_string_buffer(size.value)
    if _ip.GetAdaptersInfo(buf, C.byref(size)) != 0:
        return []
    out, p = [], C.cast(buf, C.POINTER(_Adapter))
    while p:
        a = p.contents
        ip, mask, gw = (x.decode() for x in (a.IpList.Ip, a.IpList.Mask, a.GatewayList.Ip))
        if gw and gw != "0.0.0.0" and ip != "0.0.0.0":
            out.append({"ip": ip, "mask": mask, "gateway": gw,
                        "mac": fmt_mac(a.Address[:a.AddressLength]),
                        "name": a.Description.decode("mbcs", "replace"),
                        "cidr": str(ipaddress.ip_network(f"{ip}/{mask}", strict=False))})
        p = a.Next
    return out


def primary():
    """The adapter Windows would use to reach the internet."""
    found = adapters()
    if not found:
        return None
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 53))   # picks a route; sends nothing
            mine = s.getsockname()[0]
        return next((a for a in found if a["ip"] == mine), found[0])
    except OSError:
        return found[0]


def arp(ip):
    """MAC for an on-link address, or None. Finds hosts that ignore ping."""
    mac, n = (C.c_ubyte * 8)(), C.c_ulong(8)
    if _ip.SendARP(_u32(ip), 0, mac, C.byref(n)) != 0 or n.value != 6:
        return None
    raw = bytes(mac[:6])
    return fmt_mac(raw) if any(raw) else None


def ping(ip, timeout=1000, ttl=128):
    """{'ok', 'ms', 'from', 'expired'}; `expired` marks a traceroute hop."""
    h = _ip.IcmpCreateFile()
    if h in (None, W.HANDLE(-1).value):
        return {"ok": False, "ms": None, "from": None, "expired": False}
    try:
        data = b"netman-ping-0123456789abcdef"
        size = C.sizeof(_Echo) + len(data) + 64
        buf, opts = C.create_string_buffer(size), _Opts(Ttl=ttl)
        t = time.perf_counter()
        n = _ip.IcmpSendEcho(h, _u32(ip), data, len(data), C.byref(opts), buf, size, timeout)
        took = (time.perf_counter() - t) * 1000
        if not n:
            return {"ok": False, "ms": None, "from": None, "expired": False}
        r = C.cast(buf, C.POINTER(_Echo)).contents
        # Windows reports whole milliseconds, so time sub-millisecond replies ourselves.
        ms = float(r.Rtt) if r.Rtt else round(min(took, 0.9), 1)
        return {"ok": r.Status == 0, "ms": ms, "expired": r.Status in (11013, 11014),
                "from": socket.inet_ntoa(struct.pack("<I", r.Address))}
    finally:
        _ip.IcmpCloseHandle(h)


def wake(mac, broadcast="255.255.255.255"):
    raw = bytes.fromhex(mac.replace(":", "").replace("-", ""))
    if len(raw) != 6:
        raise ValueError("A MAC address has 6 bytes")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for port in (7, 9):
            s.sendto(b"\xff" * 6 + raw * 16, (broadcast, port))


class _Blob(C.Structure):
    _fields_ = [("n", W.DWORD), ("p", C.POINTER(C.c_char))]


_k32.LocalFree.argtypes = [C.c_void_p]


def _dpapi(fn, data):
    src = _Blob(len(data), C.cast(C.create_string_buffer(data, len(data)), C.POINTER(C.c_char)))
    out = _Blob()
    if not fn(C.byref(src), None, None, None, None, 1, C.byref(out)):   # 1 = no UI
        raise OSError("Windows could not process the stored secret")
    try:
        return C.string_at(out.p, out.n)
    finally:
        _k32.LocalFree(C.cast(out.p, C.c_void_p))


def protect(text):
    """Encrypt so that only this Windows user on this PC can decrypt."""
    return _dpapi(_crypt.CryptProtectData, text.encode())


def unprotect(blob):
    return _dpapi(_crypt.CryptUnprotectData, blob).decode()
