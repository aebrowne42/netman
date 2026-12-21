"use strict";
// All device-supplied text goes through textContent (via h), never innerHTML.
const $ = s => document.querySelector(s);
const SVG = "http://www.w3.org/2000/svg";
function fill(el, props, kids) {
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "value" || k === "checked") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  el.append(...kids.flat().filter(x => x != null && x !== false));
  return el;
}
const h = (tag, props, ...kids) => fill(document.createElement(tag), props, kids);
const s = (tag, props, ...kids) => fill(document.createElementNS(SVG, tag), props, kids);

async function api(name, body, query) {
  let r;
  try {
    r = await fetch("/api/" + name + (query ? "?" + new URLSearchParams(query) : ""), body
      ? { method: "POST", headers: { "X-Netman": "1", "Content-Type": "application/json" }, body: JSON.stringify(body) } : {});
  } catch { throw Object.assign(new Error("netman isn't responding. Start it again with start.cmd."), { offline: true }); }
  const j = await r.json();
  if (!r.ok) throw Object.assign(new Error(j.error || "Request failed"), j);
  return j;
}

// --- formatting ---
const fmtMs = v => v == null ? "–" : v < 1 ? "<1 ms" : v < 10 && v % 1 ? v.toFixed(1) + " ms" : Math.round(v) + " ms";
function scale(v, base, units) {
  let i = 0;
  while (v >= base && i < units.length - 1) { v /= base; i++; }
  return (v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)) + " " + units[i];
}
const fmtBps = v => v == null ? "–" : scale(v, 1000, ["bps", "Kbps", "Mbps", "Gbps"]);
const fmtBytes = v => v == null ? "–" : scale(v, 1000, ["B", "KB", "MB", "GB", "TB"]);
const fmtTime = t => new Date(t * 1000).toLocaleString([], { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" });
function ago(t) {
  if (!t) return "never seen by netman";
  const d = state.now - t;
  return d < 90 ? "just now" : d < 3600 ? Math.round(d / 60) + " min ago" : d < 86400 ? Math.round(d / 3600) + " h ago" : fmtTime(t);
}
function duration(x) {
  const d = Math.floor(x / 86400), hr = Math.floor(x % 86400 / 3600);
  return d ? `${d} d ${hr} h` : `${hr} h ${Math.floor(x % 3600 / 60)} min`;
}
const RISKY = { 21: "FTP sends passwords unencrypted.", 23: "Telnet gives remote control with no encryption, and cheap devices often ship with a known password." };
const ICONS = {
  router: "M3 13h18v6H3zM7 16h.01M11 16h.01M12 13V8M8 6a6 6 0 0 1 8 0",
  computer: "M4 5h16v11H4zM2 19h20", phone: "M7 3h10v18H7zM11 18h2", tablet: "M5 3h14v18H5zM11 18h2",
  tv: "M3 5h18v12H3zM8 20h8", speaker: "M6 3h12v18H6zM12 7h.01M12 17a3 3 0 1 0 0-6 3 3 0 0 0 0 6",
  console: "M7 8h10a5 5 0 0 1 0 9l-3-2h-4l-3 2a5 5 0 0 1 0-9zM8 11v3M6.500 12.500h3M16 12h.01",
  printer: "M7 8V3h10v5M4 8h16v8H4zM7 13h10v8H7z", camera: "M3 7h12v10H3zM15 11l6-3v8l-6-3z",
  storage: "M4 4h16v7H4zM4 13h16v7H4zM8 7.500h.01M8 16.500h.01", "smart home": "M4 11l8-7 8 7v9H4zM10 20v-5h4v5",
  unknown: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18M9.500 9.500a2.500 2.500 0 1 1 2.500 3v1M12 17h.01" };
const icon = kind => s("svg", { width: 20, height: 20, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.6, "stroke-linejoin": "round", "stroke-linecap": "round", role: "img", "aria-label": kind },
  s("path", { d: ICONS[kind] || ICONS.unknown }));
const connText = d => d.conn.kind === "wifi" ? `Wi-Fi ${d.conn.band || ""}` : d.conn.kind === "ethernet" ? "Ethernet" : "–";
const signalWord = r => r >= -60 ? "strong" : r >= -70 ? "fair" : "weak";
const facts = rows => rows.filter(r => r && r[1] != null && r[1] !== "").flatMap(([k, v]) => [h("dt", {}, k), h("dd", {}, v)]);
const stateTag = (cls, text) => h("span", { class: "state " + cls }, text);
function portChip(p) {
  const text = (p.name || "Port") + " " + p.port;
  return p.url ? h("a", { class: "chip", href: p.url, target: "_blank", rel: "noreferrer", title: p.title || p.url, onclick: e => e.stopPropagation() }, text)
    : h("span", { class: "chip" + (RISKY[p.port] ? " risk" : ""), title: RISKY[p.port] }, (RISKY[p.port] ? "⚠ " : "") + text);
}

// --- state ---
let state = null, tab = "devices", selected = null, show = "all", sortKey = "ip", sortDir = 1, hours = 6, evShow = "all";
let stopTool = () => {};
const ipNum = ip => ip ? ip.split(".").reduce((a, b) => a * 256 + +b, 0) : Infinity;
const COLS = [
  ["name", "Device", d => d.label.toLowerCase()], ["status", "Status", d => d.online ? 0 : 1], ["ip", "IP address", d => ipNum(d.ip)],
  ["mac", "MAC address", d => d.mac || ""], ["conn", "Connection", d => connText(d) + String(1000 - (d.conn.rssi || 0))],
  ["ms", "Ping", d => d.ms ?? Infinity, "num"], ["ports", "Open services", d => -d.ports.length], ["seen", "Last seen", d => -(d.last_seen || 0)]];

async function refresh() {
  try {
    state = await api("state");
    problem(state.gateway.reachable === false ? "The gateway isn't answering, so its figures may be out of date." : "");
    render();
  } catch (e) { problem(e.message); }
}
function problem(text) { $("#problem").textContent = text; $("#problem").hidden = !text; }

function segment(el, options, current, pick) {
  const at = [...el.children].indexOf(document.activeElement);
  el.replaceChildren(...options.map(([v, label]) =>
    h("button", { type: "button", "aria-pressed": String(v === current), onclick: () => pick(v) }, label)));
  if (at >= 0) el.children[at]?.focus();
}

function render() {
  const { devices, scan, gateway: g, rates, latency } = state;
  const on = devices.filter(d => d.online).length;
  $("#scan").disabled = scan.running;
  $("#scan").textContent = scan.running ? "Scanning…" : "Scan";
  $("#scan-status").textContent = scan.running ? `${scan.phase} ${scan.done}/${scan.total}` : scan.error ? "Scan failed: " + scan.error : scan.finished ? "Scanned " + ago(scan.finished) : "";
  $("#progress i").style.width = scan.running ? 100 * scan.done / Math.max(1, scan.total) + "%" : "0";
  if (!$("#range").value && document.activeElement !== $("#range")) $("#range").value = state.net.cidr || "";
  const rx = g.fiber?.rx;
  $("#strip").replaceChildren(...[
    ["Internet", g.wan ? stateTag(g.wan.up ? "on" : "bad", g.wan.up ? "Up" : "Down") : "–"],
    ["Download", fmtBps(rates.down)], ["Upload", fmtBps(rates.up)],
    ["Internet ping", fmtMs(latency.internet)], ["Gateway ping", fmtMs(latency.gateway)],
    ["Fiber signal", rx ? `${rx.value} dBm` : "–"], ["Devices online", `${on} of ${devices.length}`],
  ].map(([k, v]) => h("div", {}, h("dt", {}, k), h("dd", {}, v))));
  if (tab === "devices") renderDevices();
  if (tab === "gateway") renderGateway();
  if (selected) renderFacts();
}

// --- devices ---
function renderDevices() {
  const all = state.devices, fresh = all.filter(d => !d.known).length, word = $("#filter").value.trim().toLowerCase(), conn = $("#conn").value;
  $("#review").hidden = !fresh;
  $("#review").replaceChildren(h("span", {}, fresh === 1 ? "1 device is new to you." : `${fresh} devices are new to you.`, " Open one to check it, or accept them all."),
    h("button", { onclick: async () => { await api("known_all", {}); refresh(); } }, "Mark all as known"));
  segment($("#seg"), [["all", `All ${all.length}`], ["on", `Online ${all.filter(d => d.online).length}`], ["off", `Offline ${all.filter(d => !d.online).length}`], ["new", `New ${fresh}`]], show, v => { show = v; renderDevices(); });
  const list = all.filter(d => (show === "all" || (show === "new" ? !d.known : d.online === (show === "on")))
    && (!conn || (conn === "guest" ? d.conn.guest : conn === "ethernet" ? d.conn.kind === conn : d.conn.band === conn))
    && (!word || [d.label, d.ip, d.mac, d.vendor, d.model, d.kind, d.notes, ...Object.values(d.names), ...d.ports.map(p => p.name + " " + p.port)].join(" ").toLowerCase().includes(word)));
  const key = COLS.find(c => c[0] === sortKey)[2];
  list.sort((a, b) => { const x = key(a), y = key(b); return (x < y ? -1 : x > y ? 1 : a.label.localeCompare(b.label)) * sortDir; });
  const focus = document.activeElement?.dataset?.focus;
  $("#table thead tr").replaceChildren(...COLS.map(([k, label, , cls]) => h("th", { class: cls, "aria-sort": k === sortKey ? (sortDir > 0 ? "ascending" : "descending") : null },
    h("button", { "data-focus": "col-" + k, onclick: () => { sortDir = k === sortKey ? -sortDir : 1; sortKey = k; renderDevices(); } }, label + (k === sortKey ? (sortDir > 0 ? " ↑" : " ↓") : "")))));
  $("#table tbody").replaceChildren(...list.map(d => h("tr", { class: (d.online ? "" : "off ") + (d.id === selected ? "sel" : ""), onclick: () => openDrawer(d.id) },
    h("td", {}, h("div", { class: "dev" }, icon(d.kind), h("div", {},
      h("button", { "data-focus": d.id }, d.label), d.self && h("span", { class: "tag" }, "This PC"), !d.known && h("span", { class: "tag" }, "New"),
      h("div", { class: "sub" }, subtitle(d))))),
    h("td", {}, stateTag(d.online ? "on" : "", d.online ? "Online" : "Offline")),
    h("td", { class: "mono nowrap" }, d.ip || "–"), h("td", { class: "mono nowrap" }, d.mac || "–"),
    h("td", { class: "nowrap" }, connText(d), d.online && d.conn.rssi ? h("div", { class: "sub" }, `${d.conn.rssi} dBm, ${signalWord(d.conn.rssi)}`) : d.conn.port ? h("div", { class: "sub" }, `Port ${d.conn.port}, ${d.conn.speed || "?"} Mbps`) : null),
    h("td", { class: "num" }, d.online && d.ms == null ? h("span", { class: "sub", title: "This device is online but ignores ping" }, "no reply") : fmtMs(d.ms)),
    h("td", {}, h("div", { class: "chips" }, d.ports.slice(0, 5).map(portChip), d.ports.length > 5 && h("span", { class: "sub" }, `+${d.ports.length - 5}`))),
    h("td", { class: "nowrap" }, d.online ? "now" : d.last_seen ? ago(d.last_seen) : d.gw_last ? "Gateway: " + d.gw_last.replace(/^\w+ (\w+ \d+) .*/, "$1") : "–"))));
  if (focus) document.querySelector(`#table [data-focus="${CSS.escape(focus)}"]`)?.focus();
  $("#empty").hidden = list.length > 0;
  $("#empty").textContent = all.length ? "No devices match these filters." : "Looking for devices. The first scan takes about 20 seconds.";
}
const subtitle = d => [...new Set([d.vendor, d.model])].filter(x => x && x !== d.label).join(", ") || (d.private_mac ? "Private MAC, vendor hidden" : "");

// --- drawer ---
const current = () => state.devices.find(d => d.id === selected);
function openDrawer(id) {
  stopTool();
  selected = id;
  const d = current(), save = ch => api("edit", { id, ...ch }).then(refresh).catch(e => problem(e.message));
  const out = h("div", { class: "out", role: "log", "aria-label": "Output", hidden: true });
  const tool = (label, name, need = d.ip) => h("button", { disabled: !need, onclick: () => { out.hidden = false; TOOLS[name](d.ip, out, "common"); } }, label);
  const launch = what => () => api("open", { host: d.ip, what }).catch(e => { out.hidden = false; say(out, e.message, "err"); });
  const web = d.ports.find(p => p.url);
  $("#drawer").replaceChildren(
    h("header", {}, icon(d.kind), h("div", {}, h("h2", { id: "d-title", tabindex: -1 }), h("div", { id: "d-state" })), h("button", { onclick: closeDrawer }, "Close")),
    h("div", { class: "actions" }, tool("Ping", "ping"), tool("Trace route", "trace"), tool("Scan ports", "ports"),
      web && h("a", { class: "button", href: web.url, target: "_blank", rel: "noreferrer" }, "Open web page"),
      h("button", { disabled: !d.ip, onclick: launch("rdp") }, "Remote Desktop"), h("button", { disabled: !d.ip, onclick: launch("smb") }, "Shared folders"),
      h("button", { disabled: !d.mac, onclick: () => { out.hidden = false; wake(d.mac, m => say(out, m)); } }, "Wake")),
    out, h("div", { id: "d-notes" }),
    h("div", { class: "fields" },
      h("label", {}, "Name", h("input", { value: d.name, placeholder: d.label, maxlength: 80, onchange: e => save({ name: e.target.value }) })),
      h("label", {}, "Type", h("select", { onchange: e => save({ type: e.target.value }) }, h("option", { value: "" }, "Auto"), Object.keys(ICONS).map(k => h("option", { value: k, selected: k === d.type }, k[0].toUpperCase() + k.slice(1))))),
      h("label", { class: "full" }, "Notes", h("textarea", { rows: 2, maxlength: 2000, value: d.notes, onchange: e => save({ notes: e.target.value }) })),
      h("label", { class: "full check" }, h("input", { type: "checkbox", checked: d.known, onchange: e => save({ known: e.target.checked }) }), "I know this device")),
    h("h3", {}, "Details"), h("dl", { class: "facts", id: "d-facts" }),
    h("h3", {}, "Ping, last 24 hours"), h("div", { class: "chart", id: "d-chart" }),
    h("h3", {}, "History"), h("div", { id: "d-events" }),
    h("h3", {}, ""), h("button", { class: "danger", onclick: async () => {
      if (confirm(`Forget ${d.label}? Its name, notes and history are deleted. If it is still on the network it will come back as new.`)) { await api("forget", { id }); closeDrawer(); refresh(); } } }, "Forget device"));
  $("#drawer").hidden = false;
  renderFacts();
  if (tab === "devices") renderDevices();
  $("#d-title").focus();
  api("history", null, { hours: 24, keys: "ms:" + id }).then(r => selected === id && chart($("#d-chart"), [{ name: "Ping", ...r["ms:" + id] }], { fmt: fmtMs, height: 120, hours: 24 })).catch(() => {});
  api("events", null, { device: id }).then(r => selected === id && $("#d-events").replaceChildren(eventTable(r.slice(0, 20), false))).catch(() => {});
}
function closeDrawer() {
  const id = selected;
  stopTool(); selected = null; $("#drawer").hidden = true;
  if (tab === "devices") { renderDevices(); document.querySelector(`[data-focus="${CSS.escape(id || "")}"]`)?.focus(); }
}
function renderFacts() {
  const d = current(), c = d?.conn;
  if (!d) return closeDrawer();
  $("#d-title").textContent = d.label;
  $("#d-state").replaceChildren(stateTag(d.online ? "on" : "", d.online ? "Online" : "Offline, last seen " + ago(d.last_seen)));
  $("#d-notes").replaceChildren(...d.ports.filter(p => RISKY[p.port]).map(p => h("p", { class: "note" }, `⚠ Port ${p.port} is open. ${RISKY[p.port]}`)));
  const mono = t => t && h("span", { class: "mono" }, t);
  $("#d-facts").replaceChildren(...facts([
    ["IP address", mono(d.ip)], ["MAC address", mono(d.mac)], ["Vendor", d.vendor || (d.private_mac ? "Hidden by a private MAC" : null)], ["Model", d.model], ["Software", d.software],
    ["Connection", c.kind && connText(d) + (c.ssid ? ` on ${c.ssid}${c.guest ? " (guest)" : ""}` : c.port ? `, gateway port ${c.port} at ${c.speed} Mbps` : "")],
    ["Signal", d.online && c.rssi ? `${c.rssi} dBm, ${signalWord(c.rssi)}` : null],
    ["Data", c.to_device != null ? `${fmtBytes(c.to_device)} received, ${fmtBytes(c.from_device)} sent (gateway counters)` : null],
    ["Wi-Fi drops", c.disconnects != null ? `${c.disconnects} disconnects` : null], ["Address type", d.alloc && d.alloc.toUpperCase()],
    ["Names found", [...new Set(Object.values(d.names))].join(", ")], ["Services", d.services.join(", ")],
    ["Open ports", d.ports.length ? h("div", { class: "chips" }, d.ports.map(portChip)) : d.ports_at ? "None of the ports checked" : "Not checked yet"],
    ["IPv6", d.ipv6.length ? mono(d.ipv6.join("\n")) : null], ["First seen", fmtTime(d.first_seen)]]));
}

// --- tools ---
function say(out, text, cls) {
  const end = out.scrollHeight - out.scrollTop - out.clientHeight < 30;
  out.append(h("p", { class: cls }, text));
  while (out.children.length > 500) out.firstChild.remove();
  if (end) out.scrollTop = out.scrollHeight;
}
function begin(out, title) {
  stopTool();
  let live = true;
  const stop = h("button", { onclick: () => stopTool() }, "Stop");
  out.replaceChildren(h("p", { class: "sum" }, title, " ", stop));
  stopTool = () => { live = false; stop.remove(); };
  return () => live;
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
const TOOLS = {
  async ping(host, out) {
    const live = begin(out, `Pinging ${host}`), times = [];
    let sent = 0;
    try {
      while (live()) {
        const r = await api("ping", { host });
        if (!live()) break;
        sent++;
        if (r.ok) times.push(r.ms);
        say(out, r.ok ? `Reply from ${r.ip}  ${fmtMs(r.ms)}` : `No reply from ${r.ip}`, r.ok ? "" : "err");
        await sleep(1000);
      }
      if (sent) say(out, `${sent} sent, ${sent - times.length} lost.` + (times.length ? ` Fastest ${fmtMs(Math.min(...times))}, average ${fmtMs(times.reduce((a, b) => a + b) / times.length)}, slowest ${fmtMs(Math.max(...times))}.` : ""), "sum");
    } catch (e) { say(out, e.message, "err"); stopTool(); }
  },
  async trace(host, out) {
    const live = begin(out, `Route to ${host}`);
    try {
      for (let ttl = 1; ttl <= 30 && live(); ttl++) {
        const r = await api("hop", { host, ttl });
        if (!live()) return;
        say(out, `${String(ttl).padStart(2)}  ${r.from ? `${fmtMs(r.ms).padStart(7)}  ${r.from}${r.name ? "  " + r.name : ""}` : "      –  no reply"}`);
        if (r.ok) { say(out, `Reached in ${ttl} hop${ttl > 1 ? "s" : ""}.`, "sum"); break; }
        if (ttl === 30) say(out, "Stopped after 30 hops without reaching it.", "err");
      }
    } catch (e) { say(out, e.message, "err"); }
    if (live()) stopTool();
  },
  async dns(host, out) {
    const live = begin(out, `Looking up ${host}`);
    try {
      const r = await api("dns", { host });
      if (!live()) return;
      r.names.forEach(n => say(out, "Name     " + n));
      r.addresses.forEach(a => say(out, "Address  " + a));
      if (!r.names.length) say(out, "No name is registered for this address.");
    } catch (e) { say(out, e.message, "err"); }
    if (live()) stopTool();
  },
  async ports(host, out, ports) {
    const live = begin(out, `Scanning ports on ${host}`);
    try {
      const r = await api("ports", { host, ports });
      if (!live()) return;
      r.open.forEach(p => say(out, `${String(p.port).padStart(5)}  ${p.name || "unknown service"}${p.title ? "  “" + p.title + "”" : ""}`));
      say(out, `${r.open.length} open of ${r.checked} checked in ${r.seconds} s.`, "sum");
      refresh();
    } catch (e) { say(out, e.message, "err"); }
    if (live()) stopTool();
  },
};
const wake = (mac, tell) => api("wake", { mac }).then(() => tell("Wake packet sent. The device must have Wake on LAN turned on.")).catch(e => tell(e.message));

// --- charts ---
function chart(el, series, { fmt, height = 180, hours }) {
  const all = series.flatMap(x => x.points.map(p => p[1])), W = Math.max(280, el.clientWidth), step = series[0].step;
  if (all.length < 2) return el.replaceChildren(h("p", { class: "hint" }, "Still collecting. The chart fills in while netman runs."));
  const end = Date.now() / 1000, start = Math.max(end - hours * 3600, Math.min(...series.flatMap(x => x.points.map(p => p[0])))), L = 66, R = 12, B = 20, T = 6;
  const raw = Math.max(...all, 1) / 3, mag = 10 ** Math.floor(Math.log10(raw)), tick = [1, 2, 2.5, 5, 10].map(m => m * mag).find(t => t >= raw), top = tick * 3;
  const x = t => L + (t - start) / (end - start) * (W - L - R), y = v => T + (1 - v / top) * (height - T - B);
  const svg = s("svg", { viewBox: `0 0 ${W} ${height}`, height, tabindex: 0, role: "img", "aria-label": series.map(q => `${q.name}, latest ${fmt(q.points.at(-1)?.[1])}`).join("; ") + ". Use the arrow keys to read values." });
  for (let i = 0; i <= 3; i++) svg.append(s("line", { class: "grid", x1: L, x2: W - R, y1: y(i * tick), y2: y(i * tick) }), s("text", { x: L - 8, y: y(i * tick) + 4, "text-anchor": "end" }, i ? fmt(i * tick) : "0"));
  const n = end - start < 600 ? 2 : W > 600 ? 5 : 3;
  for (let i = 0; i < n; i++) {
    const t = start + (end - start) * i / (n - 1), o = end - start > 90000 ? { month: "short", day: "numeric", hour: "numeric" } : { hour: "numeric", minute: "2-digit" };
    svg.append(s("text", { x: x(t), y: height - 4, "text-anchor": i === 0 ? "start" : i === n - 1 ? "end" : "middle" }, new Date(t * 1000).toLocaleString([], o)));
  }
  series.forEach((q, i) => {   // break the line where netman wasn't running
    let d = "", last = -Infinity;
    for (const [t, v] of q.points) if (t >= start) {
      const at = x(t).toFixed(1) + " " + y(v).toFixed(1);
      d += t - last > Math.max(step * 2.5, 200) ? `M${at}h.01` : "L" + at;   // h.01 shows a lone sample as a dot
      last = t;
    }
    svg.append(s("path", { d, class: "k" + (i + 1) }));
  });
  const cross = s("g", { visibility: "hidden" }), tip = h("div", { class: "tip", hidden: true });
  svg.append(cross);
  const times = [...new Set(series.flatMap(q => q.points.map(p => p[0])))].filter(t => t >= start).sort((a, b) => a - b);
  let at = times.length - 1;
  const point = i => {
    at = Math.max(0, Math.min(times.length - 1, i));
    const t = times[at], vals = series.map(q => q.points.find(p => p[0] === t)?.[1]);
    cross.setAttribute("visibility", "visible");
    cross.replaceChildren(s("line", { class: "cross", x1: x(t), x2: x(t), y1: T, y2: height - B }), ...vals.map((v, j) => v == null ? "" : s("circle", { class: "k" + (j + 1), cx: x(t), cy: y(v), r: 4.5 })).filter(Boolean));
    tip.replaceChildren(h("div", { class: "sub" }, fmtTime(t)), ...series.map((q, j) => h("div", {}, h("span", { class: "key k" + (j + 1) }), h("b", {}, fmt(vals[j])), q.name)));
    tip.hidden = false;
    const px = x(t) / W * svg.clientWidth;
    tip.style.left = (px > svg.clientWidth / 2 ? px - tip.offsetWidth - 12 : px + 12) + "px";
  };
  const hide = () => { cross.setAttribute("visibility", "hidden"); tip.hidden = true; };
  svg.addEventListener("pointermove", e => {
    const b = svg.getBoundingClientRect(), t = start + ((e.clientX - b.left) / b.width * W - L) / (W - L - R) * (end - start);
    point(times.reduce((m, v, i) => Math.abs(v - t) < Math.abs(times[m] - t) ? i : m, 0));
  });
  svg.addEventListener("pointerleave", hide); svg.addEventListener("blur", hide); svg.addEventListener("focus", () => point(at));
  svg.addEventListener("keydown", e => { const k = { ArrowLeft: -1, ArrowRight: 1 }[e.key]; if (k) { e.preventDefault(); point(at + k); } });
  const open = el.querySelector("details")?.open;
  el.replaceChildren(...[series.length > 1 && h("div", { class: "legend" }, series.map((q, i) => h("span", {}, h("i", { class: "key k" + (i + 1) }), q.name))), svg, tip,
    h("details", { open }, h("summary", {}, "Show as table"), h("div", { class: "scroll" }, table(["Time", ...series.map(q => q.name)],
      times.slice(-120).reverse().map(t => [fmtTime(t), ...series.map(q => fmt(q.points.find(p => p[0] === t)?.[1]))]))))].filter(Boolean));
}
const table = (head, rows) => h("table", {}, h("thead", {}, h("tr", {}, head.map(c => h("th", {}, c)))), h("tbody", {}, rows.map(r => h("tr", {}, r.map(c => h("td", {}, c ?? "–"))))));

// --- gateway ---
async function loadCharts() {
  if (tab !== "gateway") return;
  const want = hours, r = await api("history", null, { hours, keys: "wan_down,wan_up,lat_internet,lat_gateway" }).catch(() => null);
  if (!r || want !== hours || tab !== "gateway" || $(".chart svg:hover")) return;
  chart($("#c-wan"), [{ name: "Download", ...r.wan_down }, { name: "Upload", ...r.wan_up }], { fmt: fmtBps, hours });
  chart($("#c-lat"), [{ name: "Internet (1.1.1.1)", ...r.lat_internet }, { name: "Gateway", ...r.lat_gateway }], { fmt: fmtMs, hours });
}
function meter(label, m) {
  const [lo, hi] = m.alarm, [wl, wh] = m.warning, pos = v => Math.max(0, Math.min(100, 100 * (v - lo) / (hi - lo)));
  const st = m.value <= lo || m.value >= hi ? ["bad", "Out of range"] : m.value <= wl || m.value >= wh ? ["warn", "Near limit"] : ["on", "In range"];
  const ok = h("i", { class: "ok" }), mark = h("i", { class: "mark" });
  ok.style.left = pos(wl) + "%"; ok.style.width = pos(wh) - pos(wl) + "%"; mark.style.left = pos(m.value) + "%";
  return h("div", { class: "meter" }, h("p", {}, label, h("span", {}, h("b", {}, `${m.value} ${m.unit}`), stateTag(...st))),
    h("div", { class: "bar" }, ok, mark), h("div", { class: "ends sub" }, h("span", {}, `${lo} ${m.unit}`), h("span", {}, `${hi} ${m.unit}`)));
}
function renderGateway() {
  const { fiber: f, wan: w, lan, system: sys } = state.gateway, wait = () => h("p", { class: "hint" }, "Waiting for the gateway…");
  $("#gw-link").href = "http://" + state.net.gateway;
  segment($("#hours"), [[1, "1 hour"], [6, "6 hours"], [24, "24 hours"], [168, "7 days"], [720, "30 days"]], hours, v => { hours = v; renderGateway(); loadCharts(); });
  const bands = [["Received light", f?.rx], ["Transmitted light", f?.tx], ["Module temperature", f?.temp]].filter(([, m]) => m && m.alarm?.length === 2 && m.warning?.length === 2);
  $("#fiber").replaceChildren(...(bands.length ? bands.map(b => meter(...b)) : [wait()]));
  $("#wan").replaceChildren(...(w ? facts([["Status", stateTag(w.up ? "on" : "bad", w.up ? "Up" : "Down")], ["Public IP", w.ip], ["Public IPv6", w.ipv6], ["AT&T gateway", w.isp_gateway], ["DNS servers", w.dns.join(", ")],
    ["Since restart", `${fmtBytes(w.rx)} down, ${fmtBytes(w.tx)} up`], ["Errors", `${w.errors} errors, ${w.drops} drops`], ["Uptime", sys?.uptime && duration(sys.uptime)],
    ["Model", sys && `${sys.maker} ${sys.model}`], ["Firmware", sys?.firmware], ["Serial number", sys?.serial], ["DHCP", lan?.dhcp && `${lan.dhcp.start} to ${lan.dhcp.end}, ${lan.dhcp.free} free`]]) : [h("dd", {}, "Waiting for the gateway…")]));
  $("#radios").replaceChildren(lan ? table(["Band", "Network", "Channel", "Width", "Mode", "Security"], lan.radios.map(r => [r.band, r.ssid, r.channel, r.width, r.mode, r.security])) : wait());
  $("#lanports").replaceChildren(lan ? table(["Port", "Link", "Speed", "Errors", "Dropped"], lan.ports.map(p => [String(p.port), stateTag(p.up ? "on" : "", p.up ? "Connected" : "Empty"), p.up ? `${p.mbps} Mbps` : null, String(p.errors), p.drops.toLocaleString()])) : wait());
  const mode = String(state.has_code);
  if ($("#code").dataset.mode === mode) return;    // leave a half-typed code alone
  $("#code").dataset.mode = mode;
  const msg = h("span", { role: "status" });
  const send = async code => { msg.textContent = "Checking with the gateway…"; try { await api("gateway_code", { code }); await refresh(); } catch (e) { msg.textContent = e.message; } };
  if (state.has_code) {
    $("#code").replaceChildren(h("div", { class: "toolbar" }, [["ipalloc", "IP allocation"], ["nattable", "NAT sessions"], ["speed", "Speed test"]].map(([n, l]) => h("button", { onclick: () => loadPage(n) }, l)),
      h("button", { class: "push", onclick: () => { $("#protected").replaceChildren(); send(""); } }, "Remove access code"), msg));
  } else {
    const input = h("input", { type: "password", id: "ac", autocomplete: "off", maxlength: 32, size: 20 });
    $("#code").replaceChildren(h("p", {}, "IP allocation, NAT sessions and speed test history need the Device Access Code from the label on the gateway. It is encrypted for your Windows account and only ever sent to the gateway."),
      h("form", { class: "toolbar", onsubmit: e => { e.preventDefault(); if (input.value.trim()) send(input.value); } }, h("label", { for: "ac" }, "Device Access Code"), input, h("button", { class: "primary" }, "Save code"), msg));
  }
}
async function loadPage(name) {
  const box = $("#protected");
  box.replaceChildren(h("p", { class: "hint" }, "Loading…"));
  try {
    const secs = await api("gateway_page", null, { name });
    box.replaceChildren(...(secs.length ? secs.flatMap(x => [h("h3", {}, x.title), h("div", { class: "scroll" }, h("table", {}, h("tbody", {}, x.rows.map(r => h("tr", {}, r.map(c => h("td", {}, c)))))))]) : [h("p", { class: "hint" }, "The gateway returned nothing to show on this page.")]));
  } catch (e) { box.replaceChildren(h("p", { class: "hint" }, e.message)); }
}
async function loadLog() {
  const box = $("#fwlog");
  box.replaceChildren(h("p", { class: "hint" }, "Loading…"));
  const again = h("button", { onclick: loadLog }, "Reload log");
  try {
    const rows = await api("gateway_logs"), body = h("div", { class: "scroll" }), q = h("input", { type: "search", placeholder: "Filter log", "aria-label": "Filter log", oninput: () => draw() });
    const who = ip => { const d = state.devices.find(d => d.ip === ip || d.ipv6.includes(ip)); return d ? `${ip} (${d.label})` : ip; };
    const draw = () => { const w = q.value.toLowerCase(); body.replaceChildren(table(["Time", "From", "To", "Protocol", "Reason"], rows.map(r => [r.time.replace("T", " ").slice(0, 19), who(r.src), who(r.dst), r.proto, r.reason]).filter(r => r.join(" ").toLowerCase().includes(w)))); };
    draw();
    box.replaceChildren(h("p", { class: "hint" }, `The last ${rows.length} packets the gateway refused. A steady stream of these from unknown internet addresses is normal.`), h("div", { class: "toolbar" }, q, again), body);
  } catch (e) { box.replaceChildren(h("p", { class: "hint" }, e.message), again); }
}

// --- activity ---
const KINDS = { new: "New device", online: "Came online", offline: "Went offline", address: "Changed address", wan_up: "Internet came back", wan_down: "Internet went down" };
function eventTable(rows, withDevice = true) {
  if (!rows.length) return h("p", { class: "hint" }, "Nothing recorded yet. Changes appear here while netman runs.");
  return table(["Time", ...(withDevice ? ["Device"] : []), "Event", "Detail"], rows.map(e => {
    const d = state.devices.find(d => d.id === e.device);
    return [fmtTime(e.ts), ...(withDevice ? [d ? d.label : e.device || "Gateway"] : []), KINDS[e.kind] || e.kind, e.detail];
  }));
}
async function loadEvents() {
  segment($("#evseg"), [["all", "Everything"], ["new", "New devices"], ["presence", "Online and offline"], ["net", "Internet and addresses"]], evShow, v => { evShow = v; loadEvents(); });
  const rows = await api("events").catch(() => null);
  if (rows) $("#events").replaceChildren(eventTable(rows.filter(e => evShow === "all" || (evShow === "new" ? e.kind === "new" : evShow === "presence" ? /^(on|off)line$/.test(e.kind) : /^(wan|address)/.test(e.kind)))));
}

// --- wiring ---
function route() {
  tab = ["devices", "gateway", "tools", "activity"].find(t => "#" + t === location.hash) || "devices";
  closeDrawer();
  for (const t of ["devices", "gateway", "tools", "activity"]) $("#view-" + t).hidden = t !== tab;
  document.querySelectorAll("#tabs a").forEach(a => a.hash === "#" + tab ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  render();
  if (tab === "gateway") loadCharts();
  if (tab === "activity") loadEvents();
  if (tab === "tools") $("#hosts").replaceChildren(...state.devices.filter(d => d.ip).map(d => h("option", { value: d.ip }, d.label)));
}
$("#scan").onclick = async () => { try { await api("scan", { range: $("#range").value.trim() }); refresh(); } catch (e) { problem(e.message); } };
$("#range").onkeydown = e => { if (e.key === "Enter") $("#scan").click(); };
$("#filter").oninput = renderDevices;
$("#conn").onchange = renderDevices;
$("#load-log").onclick = loadLog;
$("#tool-form").onsubmit = e => e.preventDefault();
document.querySelectorAll("[data-tool]").forEach(b => b.onclick = () => { const host = $("#host").value.trim(); host ? TOOLS[b.dataset.tool](host, $("#tool-out"), $("#ports").value.trim()) : $("#host").focus(); });
$("#wol-form").onsubmit = e => { e.preventDefault(); wake($("#wol").value.trim(), m => $("#wol-msg").textContent = m); };
addEventListener("keydown", e => { if (e.key === "Escape" && selected) closeDrawer(); if (e.key === "/" && tab === "devices" && !/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)) { e.preventDefault(); $("#filter").focus(); } });
addEventListener("resize", () => { clearTimeout(route.t); route.t = setTimeout(loadCharts, 200); });
(async function start() {
  await refresh();
  if (!state) return setTimeout(start, 3000);
  addEventListener("hashchange", route);
  route();
  (async function poll() { await sleep(state.scan.running ? 1000 : 4000); if (!document.hidden) await refresh(); poll(); })();
  setInterval(() => { if (!document.hidden) { loadCharts(); if (tab === "activity") loadEvents(); } }, 30000);
})();
