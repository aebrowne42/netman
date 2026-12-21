# netman

A dashboard for the devices on your network. It runs on this PC and is only reachable from this PC.

**Start:** double-click `start.cmd`. It opens http://127.0.0.1:8765. Close the window to stop.

**Start at sign-in, in the background:** `python netman.py --autostart on` (undo with `off`).
History, new-device detection and charts only cover the time netman is running.

Needs Windows and Python 3.10+. No packages to install. To show device vendors, download Wireshark's MAC
list once, from this folder:

```
mkdir data
curl.exe -o data/manuf.gz https://www.wireshark.org/download/automated/data/manuf.gz
```

## What it does

- **Devices:** finds everything on the subnet by ARP, so devices that ignore ping still show up. Names come
  from the gateway, mDNS, UPnP, NetBIOS and DNS. You can name devices, add notes and mark them as known.
- **Per device:** ping, trace route, port scan, web page, Remote Desktop, shared folders, Wake on LAN.
- **Gateway (AT&T BGW320):** traffic, fiber light levels, Wi-Fi radios and client signal, Ethernet ports and
  firewall log need no login. IP allocation, NAT sessions and speed tests need the Device Access Code.
- **Activity:** new devices, online and offline changes, address changes, internet outages.

netman never changes gateway settings.

## How often it checks

| What | Every |
|---|---|
| Traffic counters | 30 s |
| Known devices, gateway device list, ping to the gateway and 1.1.1.1 | 60 s |
| Wi-Fi signal, Ethernet ports, fiber | 5 min |
| Full subnet sweep | 30 min |

A device counts as offline after three missed checks. History is kept for 30 days.

## Files

`data/netman.db` holds the inventory and history, and `data/netman.log` the log. The access code is stored in
the database, encrypted with Windows DPAPI for your account.

**Keep `data/` private.** It describes your network: device names, MAC addresses, public IP and history. Git
ignores it, along with CSV exports, but a drag-and-drop upload would not.

Tests: `python -m unittest discover tests`
