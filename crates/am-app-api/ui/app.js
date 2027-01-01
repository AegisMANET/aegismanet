"use strict";
// Everything from the API is inserted with textContent: message bodies come from the mesh.
const $ = (s) => document.querySelector(s);
let token = sessionStorage.getItem("am-token") || "";
let me = null;

function el(tag, attrs = {}, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (k === "on") for (const [ev, f] of Object.entries(v)) e.addEventListener(ev, f);
    else if (k === "class") e.className = v;
    else e.setAttribute(k, v);
  }
  for (const k of kids.flat(Infinity)) if (k != null) e.append(k instanceof Node ? k : String(k));
  return e;
}
// A circled question mark that explains something in a popup: on hover, and on a click, tap
// or key press, which keep it open until the next one, Escape, or a move elsewhere.
let tips = 0;
function helpTip(about, ...paragraphs) {
  const id = "tip-" + ++tips;
  const tip = el("div", { class: "tip hidden", role: "tooltip", id }, paragraphs.map((t) => el("p", {}, t)));
  const btn = el("button", { type: "button", "aria-label": about, "aria-describedby": id }, "?");
  const box = el("span", { class: "help" }, btn, tip);
  let pinned = false;
  const open = (on) => {
    tip.classList.toggle("hidden", !on);
    tip.style.left = "0";
    // Keep it inside a narrow window.
    if (on) tip.style.left = Math.min(0, document.documentElement.clientWidth - 8 - tip.getBoundingClientRect().right) + "px";
  };
  const close = () => { pinned = false; open(false); };
  btn.addEventListener("click", () => { pinned = !pinned; open(pinned); btn.focus(); });
  btn.addEventListener("blur", close);
  box.addEventListener("mouseenter", () => open(true));
  box.addEventListener("mouseleave", () => { if (!pinned) open(false); });
  box.addEventListener("keydown", (e) => { if (e.key === "Escape") close(); });
  return box;
}
function table(head, rows) {
  return el("table", {}, el("tr", {}, head.map((h) => el("th", {}, h))), rows.map((r) => el("tr", {}, r.map((c) => el("td", {}, c)))));
}
function dur(s) {
  if (s == null) return "";
  if (s < 90) return s + " s";
  if (s < 5400) return Math.round(s / 60) + " min";
  if (s < 172800) return (s / 3600).toFixed(1) + " h";
  return (s / 86400).toFixed(1) + " d";
}
// Replace a view's content, keeping any <details> the user opened (or closed) open (or
// closed): matched by summary text, so a page that redraws on a timer does not fold up.
function redraw(v, ...kids) {
  const was = new Map([...v.querySelectorAll("details")].map((d) => [d.querySelector("summary")?.textContent, d.open]));
  v.replaceChildren(...kids);
  for (const d of v.querySelectorAll("details")) {
    const k = d.querySelector("summary")?.textContent;
    if (was.has(k)) d.open = was.get(k);
  }
}
const shortId = (h) => (h ? h.slice(0, 8) : "");
// Node names: what each node calls itself, set by its admin and learned from neighbours
// at discovery (GET /router `names`). Names need not be unique and a neighbour heard only
// by radio may have none, so the short node id always goes along.
let nodeNames = {};
function learnNames(r) {
  if (!r) return;
  if (r.names) Object.assign(nodeNames, r.names);
  if (r.node_id && r.name) nodeNames[r.node_id] = r.name;
}
async function loadNames() { learnNames(await api("GET", "/router").catch(() => null)); }
function nodeRef(id, prefix = "") {
  const n = nodeNames[id];
  return el("span", { title: id }, prefix, n ? [n, " ", el("span", { class: "muted" }, shortId(id))] : shortId(id));
}
function showNodeName(name) {
  $("#node-name").textContent = name ? "\u00b7 " + name : "";
  document.title = name ? name + " \u00b7 AegisMANET" : "AegisMANET node";
}
// Internet gateways ("super nodes"): nodes with a working backbone uplink that carry
// messages between distant areas.
// This node's own role: with a radio, a position and internet it becomes one by itself,
// unless the operator chose otherwise; it serves (and says so in its
// hellos) only while the backbone driver has an uplink and a published record. A reason
// for not serving is the operator's to act on, so it is a warning.
function ownRole(r) {
  const b = r.backbone || {};
  if (b.serving) return el("p", {}, "This node serves as an internet gateway.");
  if (!r.gateway) {
    if (!b.driver || !b.egress || b.choice === false) return null;
    return el("p", {}, b.position ? "This node starts as an internet gateway once it is connected to another node over the internet."
      : "This node has a radio and can serve its area as an internet gateway. Say where it is, under This node's place.");
  }
  const why = b.detail || (b.driver ? "" : "no backbone driver configured");
  return el("p", { class: why ? "warn" : "" }, "This node is set up as a gateway but not serving: " + (why || "starting") + ".");
}
// What another gateway needs to list this one under its backbone `peers`: the node key,
// this node's addresses with the dial-back result, and the block to paste. Addresses the
// check did not reach are left out of the block (the driver leaves them out of its record
// too); when none passed, all of them go in.
const tomlStr = (x) => JSON.stringify(x);
function peerBlock(key, eps) {
  return "[[drivers.config.peers]]\nkey = " + tomlStr(key) + "\nendpoints = [" + eps.map(tomlStr).join(", ") + "]\n";
}
// The key's fingerprint, as `am-node peer-info` and peers added by address show it.
const fingerprint = (key) => ((key || "").slice(0, 16).match(/.{1,4}/g) || []).join("-");
function thisGateway(s, r) {
  const b = (r && r.backbone) || {};
  const eps = b.endpoints || [];
  const good = eps.filter((e) => e.answered !== false).map((e) => e.endpoint);
  const block = b.ticket ? "[[drivers.config.peers]]\nticket = " + tomlStr(b.ticket) + "\n"
    : peerBlock(s.node_key, good.length ? good : eps.map((e) => e.endpoint));
  const check = (e) => e.answered === true ? el("span", { class: "ok" }, "reached by another gateway")
    : e.answered === false ? el("span", { class: "warn" }, "not reached by the last check")
    : el("span", { class: "muted" }, e.endpoint.startsWith("relay:") ? "relay" : "not checked yet");
  return el("div", {},
    el("h3", {}, "This gateway"),
    el("p", { class: "muted" }, "To connect another gateway to this one, paste the block below under the backbone driver in the other gateway's configuration (am-node.toml). " +
      "It holds this gateway's ticket: its key and the addresses another gateway reached, signed and dated. " +
      "If the other gateway can reach this one at a fixed address, `address = \"<address>:" + (b.port || 7400) + "\"` is enough; then compare the fingerprint below with the one it shows. " +
      "The other gateway needs either only if it cannot find this one in the gateway catalog, for example the first two gateways of a network."),
    table(["", ""], [
      ["Node key", addressLine(s.node_key)],
      ["Fingerprint", el("code", {}, fingerprint(s.node_key))],
      ["Backbone port", b.port ? b.port + " (UDP)" : ""],
    ]),
    eps.length ? table(["Address", "Dial-back check"], eps.map((e) => [el("code", {}, e.endpoint), check(e)]))
      : el("p", { class: "muted" }, "No addresses yet: the backbone driver is starting or found no usable interface."),
    el("pre", { style: "user-select: all; padding: .5rem; border: 1px solid var(--b); border-radius: 6px; overflow-x: auto" }, block),
    el("button", { class: "act", on: { click: () => copyText(block, "the peer block") } }, "Copy peer block"),
    b.ticket ? el("button", { class: "act", on: { click: () => copyText(b.ticket, "the ticket") } }, "Copy ticket only") : null,
    el("p", { class: "muted" }, "Keep the addresses the other gateway can reach and drop the rest. Temporary IPv6 addresses change, so prefer a stable one. " +
      "Addresses are checked once another gateway is connected."));
}
// Where this node is. Gateways publish it, to about 17 km.
function nodePlace(b) {
  const p = b.position, input = el("input", { type: "text", placeholder: "39.47, -0.38 or IM99tl", value: p ? p[0] + ", " + p[1] : "" });
  const save = async () => {
    try { await api("PUT", "/node/position", { place: input.value }); showOk(input.value.trim() ? "Place set" : "Place removed"); show("gateways", true); }
    catch (e) { showErr(e.message); }
  };
  return el("div", {}, el("h3", {}, "This node's place"),
    el("p", { class: "muted" }, "With a place, a radio and internet, this node passes messages between its area and the rest of the mesh by itself. Everyone in the mesh then sees the place, to about 17 km, next to this node's internet addresses. " +
      "Messages from here also say which region they come from, about 120 km wide. Write latitude and longitude, or a Maidenhead locator. Leave it empty for no place."),
    el("p", {}, input, " ", el("button", { class: "act", on: { click: save } }, "Save place")));
}
// Ways into the mesh without DNS or any server: an invitation to give, and one to take.
function invitations() {
  const box = el("div", {}), text = el("textarea", { rows: 3, style: "width: 100%", placeholder: "aegisjoin1:..." });
  const show = async () => {
    const i = await api("GET", "/invitation");
    if (!i.invitation) { box.replaceChildren(el("p", { class: "muted" }, "No invitation yet: this node knows no address to put in it.")); return; }
    box.replaceChildren(i.qr ? qrCanvas(i.qr, 4) : "",
      el("pre", { style: "user-select: all; white-space: pre-wrap; overflow-wrap: anywhere" }, i.invitation),
      el("button", { class: "act", on: { click: () => copyText(i.invitation, "the invitation") } }, "Copy invitation"));
  };
  const join = async () => {
    try { await api("POST", "/invitation", { invitation: text.value }); text.value = ""; showOk("Connecting to the nodes in the invitation"); }
    catch (e) { showErr(e.message); }
  };
  return el("div", {}, el("h3", {}, "Invitations"),
    el("p", { class: "muted" }, "An invitation lets a new node join through this one, even if it finds nobody by itself. Send it, print it, or carry it on a USB stick. It names addresses of this node and a few others, so give it only to people you want to join."),
    el("button", { class: "act", on: { click: () => show().catch((e) => showErr(e.message)) } }, "Show invitation"), box,
    el("p", {}, "Did someone give you an invitation? Paste it here:"), text,
    el("button", { class: "act", on: { click: join } }, "Join"));
}
function gatewaySummary(r) {
  const n = r.gateways.length;
  const b = r.backbone || {};
  const self = b.serving ? "this node is one; " : r.gateway ? "this node is set up as one, not serving; " : "";
  if (!n) return self + "none heard";
  const last = Math.min(...r.gateways.map((g) => g.last_heard_s));
  return self + n + " heard nearby, last " + dur(last) + " ago";
}
// The gateways heard. Nothing here is this operator's to fix, so nothing is a warning:
// neighbours only claim the role (credentials are not checked over radio yet), and one
// that does not serve may simply have no internet or no radio now.
function gatewayTable(r) {
  const note = el("p", { class: "muted" }, "Gateways pass messages to distant areas over the internet. " +
    "These are the neighbours that say they are one. This node cannot check that yet.");
  if (!r.gateways.length) return el("div", {}, ownRole(r), note, el("p", {}, r.uptime_s < 86400
    ? "None heard since this node started, " + dur(r.uptime_s) + " ago. On a slow radio channel the first one can take 15 minutes or more to appear."
    : "None heard in the last 24 hours."));
  const state = (g) => g.serving === false ? el("span", { class: "muted" }, "on standby")
    : g.in_contact ? el("span", { class: "ok" }, "in contact") : el("span", { class: "muted" }, "out of range");
  return el("div", {}, ownRole(r), note, table(["Gateway", "Carrier", "Status", "First heard", "Last heard"],
    r.gateways.map((g) => [nodeRef(g.peer), g.carrier, state(g), dur(g.first_heard_s) + " ago", dur(g.last_heard_s) + " ago"])),
    r.gateways.some((g) => g.serving === false) ? el("p", { class: "muted" },
      "On standby: set up as a gateway, but when last heard it was not passing messages to distant areas, for example because it has no internet connection or no radio. Other messages still go through it as usual.") : null);
}
// The gateway map: where backbone gateways are and the regions they say they serve,
// drawn over a bundled world outline (Natural Earth, public domain; /world.json), with
// no map service. Hexagons are H3 cells: home cells about 17 km across, served regions
// about 120 km. They are what each gateway declares in its signed record, not measured
// radio coverage.
let world = null;
async function loadWorld() {
  if (world) return world;
  const r = await fetch("/world.json");
  if (!r.ok) throw new Error("world outline: HTTP " + r.status);
  const w = await r.json();
  // Delta-encoded [lng, lat] pairs in 1/scale degrees; keep each line's bounding box.
  const decode = (ls) => ls.map((d) => {
    const pts = []; let x = 0, y = 0, x0 = 180, x1 = -180, y0 = 90, y1 = -90;
    for (let i = 0; i < d.length; i += 2) {
      x += d[i]; y += d[i + 1];
      const lng = x / w.scale, lat = y / w.scale;
      pts.push([lng, lat]);
      x0 = Math.min(x0, lng); x1 = Math.max(x1, lng); y0 = Math.min(y0, lat); y1 = Math.max(y1, lat);
    }
    return { pts, box: [x0, y0, x1, y1] };
  });
  world = { land: decode(w.land), borders: decode(w.borders) };
  return world;
}
const SVG = "http://www.w3.org/2000/svg";
function svg(tag, attrs = {}, ...kids) {
  const e = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs)) e.setAttribute(k, v);
  for (const k of kids.flat()) if (k != null) e.append(k);
  return e;
}
const EGRESS = [[1, "licence-free"], [2, "amateur"], [4, "bridge"]];
// am_catalog::Reach flags, from the gateway's own dial-back check.
const REACH = [[1, "IPv6 open"], [2, "IPv6 behind a firewall (rendezvous)"], [4, "public IPv4"], [8, "IPv4 port-mapped"], [16, "IPv4 behind NAT"], [32, "via a relay"]];
const reachText = (b) => (b ? REACH.filter(([f]) => b & f).map(([, t]) => t).join(", ") : "not checked yet");
const egressText = (b) => EGRESS.filter(([f]) => b & f).map(([, t]) => t).join(", ") || "none";
// One colour per organisation, from its id; grey when none was checked.
function orgColour(org) {
  if (!org) return "#888";
  let h = 0;
  for (const ch of org) h = (h * 31 + ch.charCodeAt(0)) % 360;
  return "hsl(" + h + " 70% 45%)";
}
// What a click on the gateway map shows: the cells at that point, each with buttons to
// copy its id or address a message to it, and the gateway's details if one was clicked.
// Message classes as the composer offers them. The node refuses the ones in
// NEEDS_CREDENTIAL from anyone without a responder credential (am-host MessageClass).
const CLASSES = [["chat", "Chat"], ["reunification", "Reunification (safe / looking for)"], ["status", "Status"], ["sos", "SOS (distress)"],
  ["triage", "Triage"], ["bulletin", "Bulletin"], ["responder-ops", "Responder operations"], ["sos-ack", "SOS acknowledgement"], ["experiment", "Experiment (test traffic)"]];
const NEEDS_CREDENTIAL = new Set(["sos-ack", "responder-ops", "bulletin"]);
let composeTo = null; // { kind, to } for the Messages page to start with
function composeMessage(kind, to) { composeTo = { kind, to }; show("messages"); }
function cellRow(label, c, what) {
  return [label, el("span", {}, el("code", {}, c.cell), " ",
    el("button", { class: "act", on: { click: () => copyText(c.cell, "the cell id") } }, "Copy"), " ",
    el("button", { class: "act", on: { click: () => composeMessage("area", c.cell) } }, "Message " + what),
    el("span", { class: "muted" }, " about " + c.area_km2.toLocaleString() + " km\u00b2"))];
}
// A gateway heard over radio gives only its own area, with no signed record behind it.
const HELLO_AREA = (g) => ["Location", "what the gateway says by radio, " + dur(g.last_heard_s) + " ago; no signed record"];
function cellInfo(c, g, source) {
  const rows = [
    ["Point", c.lat.toFixed(4) + ", " + c.lng.toFixed(4) + (c.maidenhead ? " (" + c.maidenhead + ")" : "")],
    cellRow("Area cell (H3 res 5)", c.area, "this area"),
    cellRow("Region (H3 res 3)", c.region, "this region"),
  ];
  const parts = [el("h4", {}, g ? "Gateway " + (nodeNames[g.node_id] || shortId(g.node_id)) + (g.me ? " (this gateway)" : "") : "Selected point"),
    el("p", { class: "muted" }, g ? "The cells are the gateway's home cell (where it is, to about 17 km) and its region." : "The filled hexagon is the area cell; the dashed one its region. A message to a cell reaches every node inside it.")];
  if (g) rows.push(
    ["Node id", el("span", {}, el("code", {}, g.node_id), " ",
      el("button", { class: "act", on: { click: () => copyText(g.node_id, "the node id") } }, "Copy"), " ",
      el("button", { class: "act", on: { click: () => composeMessage("node", g.node_id) } }, "Message this gateway"))],
    ...(g.from_hello ? [HELLO_AREA(g)] : [["Serves", g.regions.map((r) => el("code", {}, r)).flatMap((e, i) => (i ? [", ", e] : [e]))],
    ["Radio out", egressText(g.egress)],
    ["Reachable", reachText(g.reach)],
    ["Organisation", g.org ? el("code", {}, g.org) : el("span", { class: "muted" }, source === "catalog" ? "none checked" : "not checked here")],
    ["Record expires in", g.expires_in_min + " min"]]));
  return el("div", {}, ...parts, table(["", ""], rows));
}
function gatewayMap(map, heard) {
  const gws = map.gateways || [];
  // A gateway heard over radio that does not serve, or runs an older version, gives no area.
  const off = map.source === "catalog" ? [] : heard.filter((g) => !gws.some((m) => m.node_id === g.peer));
  const unplaced = off.length ? el("p", {}, "Not on the map: ", off.map((g, i) => [i ? ", " : "", nodeRef(g.peer)]),
    ". This local node does not know where " + (off.length > 1 ? "these gateways are" : "this gateway is") + " located: gateways say where they are only while they serve, and older versions never say it by radio.") : null;
  const intro = el("p", { class: "muted" },
    (map.source === "catalog"
      ? "From this gateway's backbone catalog. Colours are organisations whose gateway credential this gateway checked; grey has none. "
      : "Learned from neighbours on local links (LAN, Wi-Fi, BLE), as records signed by each gateway. Credentials are checked only on gateways, so all are grey here. ") +
    "Over long-range radio a gateway gives only its own area: those have a dashed outline and no signed record. " +
    "Small hexagons are where each gateway is, to about 17 km; large ones are the regions it says it serves. That is a claim, not measured radio coverage.");
  if (!gws.length) return el("div", {}, intro, unplaced || el("p", { class: "muted" }, map.source === "catalog"
    ? "The catalog is empty: no other gateway is connected yet."
    : "No gateways known yet. They appear once this node hears one that serves, or hears of one over a local link."));
  const out = map.outlines || {};
  const lat0 = gws.reduce((a, g) => a + g.center[0], 0) / gws.length;
  const k = Math.cos(lat0 * Math.PI / 180);
  const P = ([lat, lng]) => [lng * k, -lat];
  // Fit every outline, with a margin; at least ~3 degrees across.
  let x0 = Infinity, x1 = -Infinity, y0 = Infinity, y1 = -Infinity;
  for (const g of gws) for (const c of [g.home_outline, ...g.regions]) for (const p of out[c] || []) {
    const [x, y] = P(p); x0 = Math.min(x0, x); x1 = Math.max(x1, x); y0 = Math.min(y0, y); y1 = Math.max(y1, y);
  }
  const pad = Math.max(1.5, (x1 - x0) * 0.25, (y1 - y0) * 0.25);
  const fit = [x0 - pad, y0 - pad, x1 - x0 + 2 * pad, y1 - y0 + 2 * pad];
  let vb = fit.slice();
  const pts = (ps) => ps.map((p) => P(p).map((n) => n.toFixed(4)).join(",")).join(" ");
  const sw = () => (vb[2] / 600).toFixed(5);
  const base = svg("g");
  const drawBase = () => {
    base.replaceChildren();
    if (!world) return;
    const vx0 = vb[0] / k, vx1 = (vb[0] + vb[2]) / k, vy0 = -(vb[1] + vb[3]), vy1 = -vb[1];
    const seen = (b) => b[2] >= vx0 && b[0] <= vx1 && b[3] >= vy0 && b[1] <= vy1;
    const path = (ls, close) => ls.filter((l) => seen(l.box)).map((l) =>
      "M" + l.pts.map(([lng, lat]) => (lng * k).toFixed(3) + "," + (-lat).toFixed(3)).join("L") + (close ? "Z" : "")).join("");
    base.append(svg("path", { d: path(world.land, true), fill: "#8882", stroke: "#8888", "stroke-width": sw() }),
      svg("path", { d: path(world.borders, false), fill: "none", stroke: "#888a", "stroke-width": sw(), "stroke-dasharray": (vb[2] / 150).toFixed(4) }));
  };
  const layer = svg("g");
  const regionsDrawn = new Set();
  for (const g of gws) {
    const col = orgColour(g.org);
    for (const r of g.regions) {
      const key = r + "|" + (g.org || "");
      if (regionsDrawn.has(key)) continue;
      regionsDrawn.add(key);
      layer.append(svg("polygon", { points: pts(out[r] || []), fill: col, "fill-opacity": "0.12", stroke: col, "stroke-opacity": "0.6", class: "gw-line" }));
    }
  }
  for (const g of gws) {
    const col = orgColour(g.org);
    const name = nodeNames[g.node_id];
    const tip = (name ? name + " " : "") + shortId(g.node_id) + (g.me ? " (this gateway)" : "") + (g.from_hello ? "\n" + HELLO_AREA(g).join(": ") :
      "\nRadio out: " + egressText(g.egress) + "\nOrganisation: " + (g.org || (map.source === "catalog" ? "none checked" : "not checked here")) +
      "\nServes " + g.regions.length + " region" + (g.regions.length === 1 ? "" : "s") + "\nRecord expires in " + g.expires_in_min + " min");
    const home = svg("polygon", { points: pts(out[g.home_outline] || []), fill: col, "fill-opacity": g.me ? "0.9" : g.from_hello ? "0.2" : "0.6", ...(g.from_hello ? { "stroke-dasharray": "0.03" } : {}), stroke: g.me ? "currentColor" : col, class: "gw-line", style: "cursor: pointer" },
      svg("title", {}, tip));
    home.gateway = g;
    layer.append(home);
  }
  const picked = svg("g");
  const map_ = svg("svg", { viewBox: vb.join(" "), role: "img", "aria-label": "Map of " + gws.length + " gateways and their regions",
    style: "width: 100%; max-width: 48rem; height: 28rem; border: 1px solid var(--b); border-radius: 8px; touch-action: none; cursor: grab" }, base, layer, picked);
  const info = el("div", {}, el("p", { class: "muted" }, "Click the map for the H3 cells there, to address a message to that area; click a gateway's small hexagon for its details."));
  // A click (not a drag): the cells at that point from the node, and the gateway if one was hit.
  const pick = async (e, g) => {
    const p = map_.createSVGPoint(); p.x = e.clientX; p.y = e.clientY;
    const q = p.matrixTransform(map_.getScreenCTM().inverse());
    const [lat, lng] = g ? g.center : [-q.y, q.x / k];
    let c;
    try { c = await api("GET", "/geo/cell?lat=" + lat.toFixed(5) + "&lng=" + lng.toFixed(5)); } catch (err) { showErr(err.message); return; }
    picked.replaceChildren(svg("polygon", { points: pts(c.region.outline), fill: "none", stroke: "currentColor", "stroke-width": sw(), "stroke-dasharray": (vb[2] / 120).toFixed(4) }),
      svg("polygon", { points: pts(c.area.outline), fill: "currentColor", "fill-opacity": "0.25", stroke: "currentColor", "stroke-width": sw() }));
    info.replaceChildren(cellInfo(c, g, map.source));
  };
  map_.addEventListener("click", (e) => {
    if (moved) return;
    let t = e.target;
    while (t && t !== map_ && !t.gateway) t = t.parentNode;
    pick(e, t && t.gateway);
  });
  const apply = () => {
    map_.setAttribute("viewBox", vb.join(" "));
    for (const e of layer.querySelectorAll(".gw-line")) e.setAttribute("stroke-width", sw());
    drawBase();
  };
  map_.addEventListener("wheel", (e) => {
    e.preventDefault();
    const r = map_.getBoundingClientRect();
    const fx = (e.clientX - r.left) / r.width, fy = (e.clientY - r.top) / r.height;
    const z = e.deltaY > 0 ? 1.25 : 0.8;
    const w = Math.min(Math.max(vb[2] * z, 0.2), 400), h = vb[3] * (w / vb[2]);
    vb = [vb[0] + (vb[2] - w) * fx, vb[1] + (vb[3] - h) * fy, w, h];
    apply();
  }, { passive: false });
  let drag = null, moved = false;
  map_.addEventListener("pointerdown", (e) => { drag = [e.clientX, e.clientY, vb[0], vb[1]]; moved = false; });
  map_.addEventListener("pointermove", (e) => {
    if (!drag) return;
    if (!moved && Math.hypot(e.clientX - drag[0], e.clientY - drag[1]) < 4) return;
    if (!moved) { moved = true; map_.setPointerCapture(e.pointerId); }
    const r = map_.getBoundingClientRect();
    const s = Math.max(vb[2] / r.width, vb[3] / r.height);
    vb = [drag[2] - (e.clientX - drag[0]) * s, drag[3] - (e.clientY - drag[1]) * s, vb[2], vb[3]];
    map_.setAttribute("viewBox", vb.join(" "));
  });
  map_.addEventListener("pointerup", () => { if (drag) { drag = null; if (moved) drawBase(); } });
  apply();
  loadWorld().then(drawBase).catch((e) => console.warn(e));
  const rows = gws.slice().sort((a, b) => (b.me - a.me) || a.node_id.localeCompare(b.node_id)).map((g) => [
    el("span", {}, el("span", { style: "color: " + orgColour(g.org) }, "\u2b22 "), nodeRef(g.node_id), g.me ? " (this gateway)" : ""),
    ...(g.from_hello ? ["", "", "", el("span", { class: "muted" }, "no record: area heard by radio " + dur(g.last_heard_s) + " ago")] : [egressText(g.egress), g.regions.length, g.org ? el("code", {}, g.org) : el("span", { class: "muted" }, map.source === "catalog" ? "none" : "not checked here"),
    g.expires_in_min + " min"])]);
  return el("div", {}, intro, unplaced, map_,
    el("div", {}, el("button", { class: "act", on: { click: () => { vb = fit.slice(); apply(); } } }, "Fit gateways"),
      el("span", { class: "muted" }, " Scroll to zoom, drag to move, click for cells and details.")),
    info,
    table(["Gateway", "Radio out", "Regions", "Organisation", "Record expires in"], rows));
}
let refreshTimer = null;
let toastTimer;
function toast(m, kind) {
  const e = $("#toast");
  e.textContent = m;
  e.className = kind;
  e.style.display = "block";
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => (e.style.display = "none"), 6000);
}
function showErr(m) { toast(m, "error"); }
function showOk(m) { toast(m, "success"); }

let lastHeaders = null; // of the last api() response
async function api(method, path, body, raw) {
  const sent = token;
  const opt = { method, headers: { Authorization: "Bearer " + sent } };
  if (body !== undefined) {
    opt.body = raw ? body : JSON.stringify(body);
    opt.headers["Content-Type"] = raw ? "text/plain" : "application/json";
  }
  const r = await fetch("/api/v1" + path, opt);
  lastHeaders = r.headers;
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  // 401 means the node no longer knows this session (it expired, or the node restarted):
  // back to sign-in rather than an error over pages that still show the old data. Only for
  // the token sent, so a late answer to a request from before a fresh sign-in is ignored.
  if (r.status === 401 && sent) { if (sent === token) signedOut(true); throw new Error("signed out"); }
  if (!r.ok) {
    const m = (data && data.error) || r.statusText;
    if (data && data.needs_card) showErr(CARD_NEEDED); else showErr(m);
    throw Object.assign(new Error(m), { needsCard: !!(data && data.needs_card) });
  }
  return data;
}

// Save the radio log's amateur contacts as an ADIF file (the request needs the session
// token, so it goes through fetch rather than a plain link).
async function downloadAdif() {
  const r = await fetch("/api/v1/radio-log/adif", { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) { const t = await r.text(); let m; try { m = JSON.parse(t).error; } catch { m = t; } showErr(m || r.statusText); return; }
  const a = el("a", { href: URL.createObjectURL(await r.blob()), download: "aegismanet.adi" });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
}

// Forget the session and everything shown under it, and show the sign-in form. `expired`:
// the node ended the session (say so), rather than the person signing out.
let eventsAbort = null;
function signedOut(expired) {
  token = ""; me = null; current = null; showSeq++;
  sessionStorage.removeItem("am-token");
  clearInterval(refreshTimer); refreshTimer = null;
  if (eventsAbort) { eventsAbort.abort(); eventsAbort = null; }
  setPending(null);
  for (const v of document.querySelectorAll(".view")) { v.classList.add("hidden"); if (v.id !== "v-events") v.replaceChildren(); }
  logNode.length = 0; logTnc.length = 0; $("#log").textContent = "";
  $("#tabs").replaceChildren();
  $("#subtabs").replaceChildren(); $("#subtabs").classList.add("hidden");
  $("#who").textContent = "";
  for (const x of ["#unsaved", "#sign-out", "#emergency-toggle", "#conn"]) $(x).classList.add("hidden");
  $("#alerts").replaceChildren();
  setEmergency(false);
  history.replaceState(null, "", location.pathname);
  $("#toast").style.display = "none";
  $("#login-note").classList.toggle("hidden", !expired);
  $("#login").classList.remove("hidden");
  $("#p-name").focus();
}
async function signOut() {
  if (isDirty() && !confirm("This page has changes that are not applied. Sign out and discard them?")) return;
  try { await api("POST", "/persons/sign-out"); } catch { /* the session is gone either way */ }
  if (token) signedOut(false);
}
$("#sign-out").addEventListener("click", signOut);

// ---- pending changes ---------------------------------------------------------------
// A page with settings stages edits and registers how to apply them; nothing changes on the
// node until Apply. Applied-but-unsaved state comes from the node (status.config_unsaved).
let pending = null; // { dirty: () => bool, plan: () => [{ method, path, body, done, keep }] }
let current = null;
function setPending(p) { pending = p; updateBar(); }
function updateBar() { $("#applybar").classList.toggle("hidden", !(pending && pending.dirty())); }
const isDirty = () => !!(pending && pending.dirty());
async function refreshSaved() {
  if (!me || !me.admin) return;
  try {
    const s = await api("GET", "/status");
    $("#unsaved").classList.toggle("hidden", s.config_unsaved !== true);
  } catch { /* shown by api() */ }
}
async function saveFile() {
  const r = await api("POST", "/config/save");
  showOk("Saved to " + r.saved);
  refreshSaved();
}
// A page's staged edits as the requests that apply them, in order. A request's `done` runs
// once it has succeeded.
let applying = false;
async function applyPending(save) {
  if (!isDirty() || applying) return;
  applying = true;
  const page = pending;
  try {
    let plan;
    // Nothing is sent before the plan is complete and the operator is ready, so a failure
    // here leaves the edits to be corrected.
    try {
      plan = page.plan();
      if (!(await readyToTransmit(plan)) || page !== pending) return;
    } catch (e) { if (e && e.message) showErr(e.message); return; }
    try {
      for (const c of plan) {
        try { await api(c.method, c.path, c.body); } catch (e) { e.keep = c.keep; throw e; }
        if (c.done) c.done();
      }
    } catch (e) {
      if (e && e.message) showErr(e.message);
      // `keep`: nothing was lost on the node's side, so leave the edits to be corrected.
      if (!(e && e.keep)) show(current, true);
      refreshSaved(); return;
    }
    if (save) await saveFile(); else { showOk("Applied"); refreshSaved(); }
    show(current, true);
  } finally { applying = false; }
}
// Ask the node which radios these requests would take from silent to transmitting, and if
// there are any, ask the operator before anything is sent.
async function readyToTransmit(plan) {
  const p = { drivers: {}, audio: {}, frequencies: {}, unattended: [] };
  let any = false;
  for (const c of plan) {
    const [, what, id] = c.path.split("/"), name = decodeURIComponent(id || "");
    if (what === "drivers") p.drivers[name || c.body.name] = c.method === "DELETE" ? null : c.body;
    else if (what === "audio") p.audio[name] = c.body;
    else if (what === "frequencies") p.frequencies[name] = c.body;
    else if (what === "components") p[name] = c.body;
    else if (what === "region") p.region = c.body;
    else if (what === "profile") p.profile = c.body.id;
    else if (c.path === "/operator/unattended") p.unattended.push(c.body);
    else continue;
    any = true;
  }
  if (!any) return true;
  const { starting } = await api("POST", "/transmit-check", p);
  return !starting.length || askReady(starting);
}
function askReady(radios) {
  return new Promise((answer) => {
    const say = (yes) => () => { answer(yes); box.close(); };
    const box = el("dialog", { role: "alertdialog", "aria-labelledby": "ready-title", "aria-describedby": "ready-text" },
      el("h3", { id: "ready-title" }, "The radio is about to transmit"),
      el("div", { id: "ready-text" },
        el("p", {}, "Ensure your radio is properly tuned and configured for transmitting. Transmissions will begin when you click READY in this dialog. Use CANCEL to return without activating the radio."),
        el("p", {}, radios.length > 1 ? "Radios: " : "Radio: ", el("strong", {}, radios.map((r) => r.name + (r.frequency_hz ? " (" + r.frequency_hz / 1e6 + " MHz)" : "")).join(", ")))),
      el("div", { class: "toolbar" },
        el("button", { class: "act", type: "button", autofocus: "", on: { click: say(false) } }, "CANCEL"),
        el("button", { class: "act", type: "button", on: { click: say(true) } }, "READY")));
    // Escape closes it too, which is a no.
    box.addEventListener("close", () => { answer(false); box.remove(); });
    document.body.append(box);
    box.showModal();
  });
}
$("#apply").addEventListener("click", () => applyPending(false));
$("#apply-save").addEventListener("click", () => applyPending(true));
$("#discard").addEventListener("click", () => show(current, true));
$("#save-now").addEventListener("click", () => saveFile().catch(() => {}));
$("#emergency-toggle").addEventListener("click", () => {
  const on = !emergency;
  if (isDirty() && !confirm("This page has changes that are not applied. Leave and discard them?")) return;
  if (!on && emergencyByNode && !confirm("This node is in emergency mode. Show the full screen anyway?")) return;
  if (on) localStorage.setItem("am-emergency", "1");
  else if (emergencyByNode) localStorage.setItem("am-emergency", "0");
  else localStorage.removeItem("am-emergency");
  setEmergency(on);
  show(defaultPage(), true);
});
window.addEventListener("beforeunload", (e) => { if (isDirty()) { e.preventDefault(); e.returnValue = ""; } });

// The host's own network hardware (GET /interfaces), shown on the Drivers page next to the
// drivers that use it. Use puts a driver for that interface in the editor.
function hostHardware(p, instances, open) {
  // A lan-udp driver with no interface named is on every one that has an address.
  const onAll = (i, f) => i.kind === "lan-udp" && i.on && !i.config.interface && !i.config.bind && i.config.discovery !== false
    && f.addrs.length > 0 && !(p.os === "macos" && /^(awdl|llw)/.test(f.name));
  const usedBy = (f) => instances.filter((i) => i.config && (i.config.interface === f.name || onAll(i, f))).map((i) => i.name);
  const wifi = new Map((p.wifi || []).map((w) => [w.interface, w]));
  const wifiText = (name) => {
    const w = wifi.get(name);
    if (!w) return "";
    if (w.error) return el("span", { class: "muted" }, w.error);
    const s = w.status;
    const can = [s.can_host_ap && "can host an access point", s.wifi_direct && "Wi-Fi Direct", s.wifi_aware && "Wi-Fi Aware"].filter(Boolean);
    return (s.ssid ? "on " + s.ssid : "not associated") + (can.length ? "; " + can.join(", ") : "");
  };
  const driverKind = { ethernet: "ethernet", wifi: "wifi" };
  const ifs = (p.interfaces || []).filter((i) => !i.loopback)
    .sort((a, b) => (b.up - a.up) || (a.kind === "other") - (b.kind === "other") || a.name.localeCompare(b.name));
  const rows = ifs.map((i) => {
    const used = usedBy(i);
    const addrs = [...i.addrs].sort((a, b) => a.includes(":") - b.includes(":"));
    const kind = driverKind[i.kind] || "lan-udp";
    // Offer a driver only where one could carry traffic: up, unused, with an IPv4 address
    // (link-local-only tunnels and peer-to-peer interfaces would discover nobody).
    const use = i.up && !used.length && addrs.some((a) => !a.includes(":") && !a.startsWith("169.254."))
      ? el("button", { class: "act", on: { click: () => open(null, JSON.stringify({ name: i.name, kind, enabled: true, config: { interface: i.name } }, null, 2), false) } }, "Use")
      : "";
    return [i.name, i.kind, el("span", { class: i.up ? "ok" : "muted" }, i.up ? "up" : "down"),
      addrs.length ? addrs.join(", ") : el("span", { class: "muted" }, "none"), wifiText(i.name), used.join(", "), use];
  });
  const ble = p.ble || {};
  return [
    el("h3", {}, "This computer's network hardware"),
    el("p", { class: "muted" }, "Use fills in the form to add a driver for that interface."),
    table(["", ""], [
      ["Operating system", p.os || "unknown"],
      ["Bluetooth LE", ble.backend && ble.backend !== "none"
        ? ble.backend + (ble.implemented ? " (the ble driver can use it)" : " (not supported by this build yet)")
        : el("span", { class: "muted" }, "no Bluetooth LE support on this platform")],
    ]),
    rows.length
      ? table(["Interface", "Type", "State", "Addresses", "Wi-Fi", "Used by", ""], rows)
      : el("p", { class: "muted" }, "No network interfaces found."),
  ];
}

// Peers added by address: nodes multicast discovery cannot reach, across a router or a VPN
// tunnel. Each lives in a LAN driver's config.peers. Edits are staged with the rest of the
// Drivers page; whether each peer answers is redrawn from GET /drivers every 3 s.
const LAN_KINDS = ["lan-udp", "ethernet", "wifi"];
const PEER_STATE = {
  answering: ["ok", "answering"],
  waiting: ["warn", "no answer yet"],
  silent: ["bad", "stopped answering"],
  resolving: ["muted", "looking up the name"],
  unresolved: ["bad", "cannot use this address"],
};
function peerSection(d) {
  const NEW = "\u0000new";
  const lans = d.instances.filter((i) => LAN_KINDS.includes(i.kind));
  const saved = (n) => (n === NEW ? [] : (lans.find((i) => i.name === n).config || {}).peers || []);
  const edits = new Map(); // instance -> staged address list
  const list = (n) => (edits.has(n) ? edits.get(n) : saved(n));
  const same = (a, b) => a.length === b.length && a.every((x, k) => x === b[k]);
  const changed = () => [...edits.keys()].filter((n) => !same(edits.get(n), saved(n)) && !(n === NEW && !edits.get(n).length));
  let live = new Map();
  const setLive = (instances) => {
    live = new Map();
    for (const i of instances) for (const p of i.status.peers || []) live.set(i.name + "\u0000" + p.address, { p, running: i.status.state });
  };
  setLive(d.instances);
  let newName = "peers";
  for (let k = 2; d.instances.some((i) => i.name === newName); k++) newName = "peers-" + k;
  const label = (n) => (n === NEW ? "new lan-udp driver '" + newName + "'" : n);

  const rowsBody = el("tbody");
  const draw = () => {
    const rows = [];
    for (const n of [...lans.map((i) => i.name), ...(edits.has(NEW) ? [NEW] : [])]) {
      const was = saved(n), now = list(n);
      for (const a of [...new Set([...was, ...now])]) {
        const added = !was.includes(a), gone = !now.includes(a);
        let state, node = "";
        if (added) state = el("span", { class: "muted" }, "added; Apply to start");
        else if (gone) state = el("span", { class: "muted" }, "removed; Apply to stop");
        else {
          const l = live.get(n + "\u0000" + a);
          if (!l) state = el("span", { class: "muted" }, "driver not running");
          else {
            const [cls, txt] = PEER_STATE[l.p.state] || ["muted", l.p.state];
            const extra = l.p.state === "unresolved" ? ": " + (l.p.detail || "") : l.p.resolved && l.p.resolved !== a ? " (" + l.p.resolved + ")" : "";
            state = el("span", { class: cls }, txt + extra);
            if (l.p.node) node = nodeRef(l.p.node);
          }
        }
        const btn = el("button", { class: "act", on: { click: () => {
          const cur = list(n);
          edits.set(n, gone ? [...cur, a] : cur.filter((x) => x !== a));
          draw(); updateBar();
        } } }, gone ? "Undo remove" : "Remove");
        const tr = el("tr", {}, [label(n), a, state, node, el("div", { class: "rowacts" }, btn)].map((c) => el("td", {}, c)));
        if (gone) tr.classList.add("removed");
        if (added) tr.classList.add("changed");
        rows.push(tr);
      }
    }
    rowsBody.replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colspan: 5, class: "muted" }, "None yet."))]));
  };
  draw();

  const sel = el("select", { "aria-label": "driver" },
    lans.map((i) => el("option", { value: i.name }, i.name + " (" + i.kind + (i.config && i.config.interface ? " on " + i.config.interface : "") + ")")),
    el("option", { value: NEW }, label(NEW)));
  const addr = el("input", { placeholder: "10.0.0.5 or node.example.net:4717", size: 30, "aria-label": "peer address" });
  const add = () => {
    const a = addr.value.trim();
    if (!a) { addr.focus(); return; }
    if (/\s/.test(a)) { showErr("An address has no spaces: an IP address or host name, optionally with :port"); return; }
    const n = sel.value;
    if (list(n).includes(a)) { showErr(a + " is already a peer of " + label(n)); return; }
    edits.set(n, [...list(n), a]);
    addr.value = ""; draw(); updateBar();
  };
  addr.addEventListener("keydown", (e) => { if (e.key === "Enter") add(); });
  const section = el("fieldset", {}, el("legend", {}, "Peers by address"),
    el("p", { class: "muted" }, "Discovery only finds nodes on the same network segment. A node across a router or a VPN tunnel is added here by its IP address or host name (port 4717 unless you give one). This node then keeps sending to it, and shows it as answering once it replies."),
    el("table", {}, el("thead", {}, el("tr", {}, ["Driver", "Address", "State", "Node", ""].map((h) => el("th", {}, h)))), rowsBody),
    el("div", {}, "Add ", addr, " to ", sel, " ", el("button", { class: "act", on: { click: add } }, "Add peer")));

  return {
    section,
    changed,
    dirty: () => changed().length > 0,
    refresh: (instances) => { setLive(instances); draw(); },
    // Before anything is sent: the JSON editor must not hold the same driver.
    check: (edited) => {
      for (const n of changed()) if (edited && edited.name === n) throw new Error("Driver '" + n + "' has peer changes and is open in the editor: apply one, then the other.");
    },
    plan: (body, toggled, removed) => changed().filter((n) => !removed.has(n)).map((n) => {
      if (n === NEW) return { method: "POST", path: "/drivers", body: { name: newName, kind: "lan-udp", enabled: true, config: { discovery: false, peers: edits.get(NEW) } } };
      const b = body(d.instances.find((x) => x.name === n));
      return { method: "PUT", path: "/drivers/" + encodeURIComponent(n), body: { ...b, enabled: toggled.has(n) ? toggled.get(n) : b.enabled, config: { ...(b.config || {}), peers: edits.get(n) } } };
    }),
  };
}

// Each attached radio: what its TNC is, how a software one is started, the sound card it
// uses, and how loud the radio comes in on that card. Staged with the rest of the Drivers
// page, except for the receive volume.
const TNC_TYPES = [["manual", "Manual: I start it myself"], ["direwolf", "Direwolf: the node starts it"], ["graywolf", "Graywolf: the node starts it"], ["hardware", "Hardware TNC"]];
const DEFAULT_KISS = "127.0.0.1:8001";
const runsTnc = (cfg) => ["direwolf", "graywolf"].includes(cfg.tnc?.type);
// A modem program reached over TCP decodes sound, probably from a card of this computer. A
// hardware TNC hears the radio itself.
const hearsSound = (i) => i.kind === "kiss" && (i.config.link?.type === "tcp" || runsTnc(i.config));
const pttHelp = () => helpTip("What is push-to-talk?",
  "Push-to-talk is the signal that switches the radio from receive to transmit. The computer gives it on one line, RTS or DTR, of a serial port, usually one inside the USB cable or adapter between the computer and the radio.",
  "To find the right port, unplug the adapter and reload this page: the port that is gone from the list is the one. Plug it in again and reload before you choose it.",
  "Choose RTS, unless the adapter's manual says DTR. Some sound cards have a pin of their own for this instead (CM108).",
  "With None, the computer does not switch the radio to transmit. That is a safe way to try receiving first, as long as VOX is off on the radio.");
async function tncSection(d) {
  const isTnc = (i) => i.kind === "kiss" && i.config.profile === "amateur-tnc";
  const radios = d.instances.filter((i) => isTnc(i) || hearsSound(i));
  if (!radios.length) return { section: "", meters: [], dirty: () => false, handled: () => [], check: () => {}, plan: () => [] };
  const [audio, inputs, found, ...programs] = await Promise.all([
    api("GET", "/audio").catch(() => ({ radios: {} })), api("GET", "/audio/inputs").then((x) => x.inputs || []).catch(() => []), api("GET", "/drivers/detect").catch(() => []),
    ...radios.map((i) => api("GET", "/drivers/" + encodeURIComponent(i.name) + "/tnc").then((x) => x.programs).catch(() => []))]);
  const ports = found.filter((x) => x.port);
  const pttKey = (p) => (p ? JSON.stringify([p.line, p.port || ""]) : "");
  // The push-to-talk choices: the usual ones first, the rest under "Other". The Digirig's
  // USB chip is Silicon Labs' CP2102. Other devices have it too, so it is only a likely sign.
  const pttChoices = (chosen) => {
    const line = (l) => (o) => [pttKey({ line: l, port: o.port }), l.toUpperCase() + " of " + o.label + ", " + o.port];
    const usb = ports.filter((o) => / USB [0-9a-f]{4}:/.test(o.detail)), digirig = usb.filter((o) => o.detail.endsWith(" USB 10c4:ea60"));
    const maybe = digirig.length === 1 ? "Likely a Digirig: " : "Could be a Digirig: ";
    const usual = [...digirig.map(line("rts")).map(([k, t]) => [k, maybe + t]), ...usb.filter((o) => !digirig.includes(o)).map(line("rts"))];
    const other = [...ports.filter((o) => !usb.includes(o)).map(line("rts")), ...ports.map(line("dtr")), [pttKey({ line: "cm108" }), "The sound card's own pin (CM108)"]];
    const gone = chosen && ![...usual, ...other].some(([k]) => k === chosen) ? JSON.parse(chosen) : null;
    return [["", "None: receive only, or the radio keys itself (VOX)"], ...(gone ? [[chosen, gone[0].toUpperCase() + " of " + gone[1] + " (not connected)"]] : []),
      ...(usual.length ? [["USB adapters", usual]] : []), ["Other", other]];
  };
  const drafts = radios.map((i, n) => {
    const c = i.config, link = c.link || {}, t = c.tnc || {};
    const x = { name: i.name, enabled: i.enabled, on: i.on, config: c, programs: new Map(programs[n].map((p) => [p.id, p])),
      type: !isTnc(i) ? "" : t.type || (link.type === "serial" || link.type === "ble" ? "hardware" : "manual"),
      address: link.type === "tcp" ? link.address : DEFAULT_KISS, path: link.path || "", baud: String(link.baud || 9600),
      card: audio.radios[i.name]?.input || "", cardName: audio.radios[i.name]?.name || "", ptt: pttKey(t.ptt), commands: {} };
    for (const p of x.programs.values()) x.commands[p.id] = p.command;
    if (t.command && t.type in x.commands) x.commands[t.type] = t.command;
    x.was = key(x); x.cardWas = x.card;
    x.meter = volumeMeter(x.name, false, () => (x.card === x.cardWas ? "" : x.cardWas ? "This is still the sound card in use. Press Apply to measure the one chosen above." : "Press Apply to measure the sound card chosen above."));
    return x;
  });
  function key(x) {
    return JSON.stringify([x.type, x.type === "hardware" ? [x.path, x.baud] : x.type === "direwolf" ? [x.ptt, x.commands.direwolf] : [x.address, x.commands[x.type]]]);
  }
  const linkChanged = (x) => key(x) !== x.was, cardChanged = (x) => x.type !== "hardware" && x.card !== x.cardWas;
  const changed = () => drafts.filter((x) => linkChanged(x) || cardChanged(x)).map((x) => x.name);
  // The driver's settings with this TNC. The rest stays as it was.
  const configOf = (x) => {
    const fail = (what) => new Error("Radio '" + x.name + "': " + what);
    const cfg = structuredClone(x.config), was = cfg.link || {}, p = x.programs.get(x.type);
    const address = () => { if (!/^\S+:\d+$/.test(x.address.trim())) throw fail("enter the TNC's address and port, such as " + DEFAULT_KISS + "."); return { type: "tcp", address: x.address.trim() }; };
    cfg.tnc = { type: x.type };
    if (x.type === "hardware") {
      if (x.path || was.type !== "ble") {
        if (!x.path) throw fail("choose the port the TNC is on.");
        if (!(Number(x.baud) > 0)) throw fail("enter the speed of the port.");
        cfg.link = { type: "serial", path: x.path, baud: Number(x.baud) };
      }
    } else if (x.type === "direwolf") cfg.link = !p?.pty || (runsTnc(x.config) && was.type === "tcp" && x.config.tnc.type === "direwolf") ? address() : { type: "pty" };
    else cfg.link = address();
    if (p) {
      const c = x.commands[x.type].trim();
      if (c && c !== p.command) cfg.tnc.command = c;
      if (x.type === "direwolf" && x.ptt) { const [line, port] = JSON.parse(x.ptt); cfg.tnc.ptt = port ? { line, port } : { line }; }
    }
    return cfg;
  };
  const pick = (what, value, options, set) => {
    const s = el("select", { "aria-label": what }, options.map(function option([k, t]) {
      if (Array.isArray(t)) return el("optgroup", { label: k }, t.map(option));
      const o = el("option", { value: k }, t); if (k === value) o.selected = true; return o;
    }));
    s.addEventListener("change", () => { set(s.value); updateBar(); });
    return s;
  };
  const text = (what, value, attrs, set) => { const i = el("input", { "aria-label": what, spellcheck: "false", ...attrs }); i.value = value; i.addEventListener("input", () => { set(i.value); updateBar(); }); return i; };
  const boxes = drafts.map((x) => {
    const box = el("fieldset", {}, el("legend", {}, x.name + (x.on ? "" : " (disabled)")));
    const fields = el("div");
    const draw = () => {
      const p = x.programs.get(x.type), of = " of " + x.name, rows = [];
      const row = (label, field, note) => rows.push(el("span", {}, label), el("div", {}, field, note ? el("div", { class: "muted" }, note) : ""));
      const address = (note) => row("KISS address", text("KISS address" + of, x.address, { size: 24 }, (v) => { x.address = v; }), note);
      if (x.type === "manual") address("Where the TNC program you run accepts KISS connections, or a TNC on the network.");
      if (x.type === "hardware") {
        const known = ports.some((o) => o.port === x.path);
        row("Port", pick("Port" + of, x.path, [["", x.config.link?.type === "ble" ? "Bluetooth: " + x.config.link.device : "Choose"], ...(x.path && !known ? [[x.path, x.path + " (not connected)"]] : []), ...ports.map((o) => [o.port, o.label + ", " + o.port])], (v) => { x.path = v; }),
          "A TNC box, or one built into the radio, on USB, a serial port or a paired Bluetooth serial port. It has its own modem, so there is no sound card to choose.");
        row("Speed (baud)", text("Speed" + of, x.baud, { size: 8, inputmode: "numeric" }, (v) => { x.baud = v; }), "Most USB devices ignore it.");
      }
      // Without a program to start, the card only serves the receive volume. The TNC may
      // also be on another computer, so stay quiet where this one has no sound input.
      const card = x.type !== "hardware" && (p || inputs.length > 0 || x.cardWas);
      if (card) {
        const known = inputs.some((i) => i.id === x.card);
        row("Sound card", pick("Sound card of " + x.name, x.card, [["", "Not chosen"], ...(x.card && !known ? [[x.card, (x.cardName || x.card) + " (not connected)"]] : []), ...inputs.map((i) => [i.id, i.name])],
          (v) => { x.card = v; x.cardName = inputs.find((i) => i.id === v)?.name || x.cardName; x.meter.redraw(); }),
        p ? "The one the radio is connected to." + (x.type === "graywolf" ? " Choose the same card in Graywolf." : "")
          : "The one the radio is connected to, if it is on this computer. The node uses it only to show the receive volume below.");
      }
      if (p) {
        if (x.type === "direwolf") {
          row(el("span", {}, "Push-to-talk ", pttHelp()), pick("Push-to-talk" + of, x.ptt, pttChoices(x.ptt), (v) => { x.ptt = v; }), "What puts the radio in transmit. Most interface cables, the Digirig included, use RTS.");
        }
        if (x.type === "graywolf") address("Where Graywolf accepts KISS connections once you have set that up.");
        const reset = el("button", { class: "act", type: "button", on: { click: () => { x.commands[x.type] = p.command; draw(); updateBar(); } } }, "Default");
        const cmd = text("Startup command" + of, x.commands[x.type], { style: "width: min(44rem, 100%); box-sizing: border-box; font-family: ui-monospace, monospace; font-size: .85rem" }, (v) => { x.commands[x.type] = v; });
        row("Startup command", [cmd, " ", reset], "The node starts this program with its own rights, stops it with the radio, and starts it again if it ends. No shell reads the command.");
        const install = /^https:/.test(p.install) ? el("a", { href: p.install, target: "_blank", rel: "noreferrer" }, p.install) : el("code", {}, p.install);
        row(p.title, p.found ? el("span", { class: "ok" }, "found: " + p.found) : [el("span", { class: "warn" }, "not found on this computer. "), "Install it: ", install]);
        if (x.type === "direwolf") {
          row("Settings file", el("code", {}, p.settings), "Made when Direwolf first starts. The sound card and push-to-talk above go into its marked lines. Add anything else to the file, or name your own file in the command.");
          if (!p.pty) row("Network", el("span", { class: "warn" }, "Direwolf accepts connections from other computers on port " + x.address.split(":").pop() + ". Block that port in this computer's firewall, or others on your network can transmit through your radio."));
        } else row("First time", el("div", {}, "Open Graywolf's own page, ", el("a", { href: "http://127.0.0.1:8080", target: "_blank", rel: "noreferrer" }, "http://127.0.0.1:8080"), ", on the node's computer. Set up its sound card, push-to-talk and channel there, then add a TCP KISS interface on the port above, limited to this computer. It keeps these in ", el("code", {}, p.settings), "."));
        rows.push(el("span"), el("div", { class: "muted" }, "On a Mac, allow the microphone when asked. The microphone indicator stays on while the program runs. What it prints is in the ", pageLink("events", "Event log"), "."));
      }
      fields.replaceChildren(el("div", { class: "formgrid" }, rows), card ? x.meter.box : "");
    };
    draw();
    box.append(x.type === "" ? "" : el("div", { class: "toolbar" }, el("label", {}, "TNC type ", pick("TNC type of " + x.name, x.type, TNC_TYPES, (v) => { x.type = v; draw(); }))), fields);
    return box;
  });
  return {
    section: el("div", {}, el("h3", {}, "Radios and their TNCs"), el("p", { class: "muted" }, "A TNC turns messages into sound for the radio and back. Applying a change here restarts the radio's link. The receive volume settings act at once."), boxes),
    meters: drafts.map((x) => x.meter),
    changed,
    dirty: () => changed().length > 0,
    check: (edited) => {
      for (const n of changed()) if (edited && edited.name === n) throw new Error("Radio '" + n + "' has TNC changes and is open in the editor: apply one, then the other.");
      for (const x of drafts) if (linkChanged(x)) configOf(x);
    },
    plan: (toggled, removed) => drafts.filter((x) => !removed.has(x.name)).flatMap((x) => {
      const path = encodeURIComponent(x.name), out = [];
      if (cardChanged(x)) out.push({ method: "PUT", path: "/audio/" + path, body: x.card ? { input: x.card, name: x.cardName, auto_gain: false } : null, done: () => { x.cardWas = x.card; } });
      // A hardware TNC hears the radio itself: stop listening to the card used before.
      if (x.type === "hardware" && linkChanged(x) && x.cardWas) out.push({ method: "PUT", path: "/audio/" + path, body: null, done: () => { x.card = x.cardWas = ""; } });
      if (linkChanged(x)) out.push({ method: "PUT", path: "/drivers/" + path, body: { name: x.name, kind: "kiss", enabled: toggled.has(x.name) ? toggled.get(x.name) : x.enabled, config: configOf(x) }, done: () => { x.was = key(x); } });
      return out;
    }),
    handled: () => drafts.filter(linkChanged).map((x) => x.name),
  };
}

// Copy text. navigator.clipboard needs a secure context (HTTPS or localhost), and a node
// is usually reached over plain HTTP on the local network, so fall back to a selection.
async function copyText(t, what) {
  try { await navigator.clipboard.writeText(t); }
  catch {
    const ta = el("textarea", { readonly: "", style: "position:fixed;opacity:0" }); ta.value = t;
    document.body.append(ta); ta.select();
    const done = document.execCommand("copy"); ta.remove();
    if (!done) { showErr("Could not copy: select the text and copy it by hand."); return; }
  }
  showOk("Copied " + (what || t));
}
// Draw a QR code ({size, rows of "0"/"1"}) on a canvas, with the four-module quiet zone.
function qrCanvas(q, px = 6) {
  const n = q.size + 8, c = el("canvas", { width: n * px, height: n * px, role: "img", "aria-label": "QR code" });
  const g = c.getContext("2d");
  g.fillStyle = "#fff"; g.fillRect(0, 0, n * px, n * px); g.fillStyle = "#000";
  q.rows.forEach((r, y) => { for (let x = 0; x < r.length; x++) if (r[x] === "1") g.fillRect((x + 4) * px, (y + 4) * px, px, px); });
  return c;
}
function addressLine(a) {
  return el("span", {}, el("code", { class: "addr" }, a), " ",
    el("button", { class: "act", on: { click: () => copyText(a) } }, "Copy"));
}

// The handle's name part for a full name, as the phone app suggests it: ASCII letters and
// digits kept and lowercased, every other run of characters made one ".", cut to 32.
// Accents are dropped first, so "López" gives "lopez".
function suggestHandle(full) {
  let out = "", gap = false;
  for (const c of full.normalize("NFD").replace(/\p{M}/gu, "")) {
    if (/[A-Za-z0-9]/.test(c)) { if (gap && out) out += "."; gap = false; out += c.toLowerCase(); }
    else gap = true;
    if (out.length >= 32) break;
  }
  return out.replace(/\.+$/, "");
}
function download(name, b64) {
  const bin = atob(b64), bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  const a = el("a", { href: URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" })), download: name });
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 60000);
}
// Add a person at the desk, for someone without a phone; the result is handed to them.
function addPersonForm() {
  const full = el("input", { placeholder: "full name", size: 28, "aria-label": "Person's full name" });
  const handle = el("input", { placeholder: "name part", size: 20, "aria-label": "Handle name part" });
  let edited = false;
  full.addEventListener("input", () => { if (!edited) handle.value = suggestHandle(full.value); });
  handle.addEventListener("input", () => { edited = handle.value !== ""; });
  const pw = el("input", { type: "password", placeholder: "archive password (8+ characters)", size: 30, autocomplete: "new-password", "aria-label": "New archive password" });
  const pw2 = el("input", { type: "password", placeholder: "password again", size: 20, autocomplete: "new-password", "aria-label": "New archive password again" });
  const list = el("input", { type: "checkbox" }); list.checked = true;
  const card = el("input", { type: "checkbox" });
  const keep = el("input", { type: "checkbox" }); keep.checked = true;
  const out = el("div");
  const go = el("button", { class: "act", on: { click: async () => {
    if (pw.value !== pw2.value) { showErr("The two passwords differ."); return; }
    go.disabled = true; go.textContent = "Creating…";
    let r;
    try { r = await api("POST", "/persons", { full_name: full.value, name: handle.value, password: pw.value, list_in_directory: list.checked, card_factor: card.checked, keep: keep.checked }); }
    catch { return; } finally { go.disabled = false; go.textContent = "Create person"; }
    pw.value = pw2.value = ""; full.value = handle.value = ""; edited = false; list.checked = true; card.checked = false;
    const kept = keep.checked;
    keep.checked = true;
    const save = () => download(r.file_name, r.archive);
    save();
    out.replaceChildren(el("fieldset", {}, el("legend", {}, "Created: hand this to the person"),
      el("p", {}, addressLine(r.address)), qrCanvas(r.address_qr),
      table(["", ""], [["Fingerprint", r.fingerprint], ["Listed in the directory", r.listed ? "yes" : "no"],
        ["Archive file", el("span", {}, r.file_name + " (downloaded) ", el("button", { class: "act", on: { click: save } }, "Download again"))]]),
      el("p", {}, el("strong", {}, "Recovery code: "), el("code", {}, r.recovery_code)),
      el("p", { class: "warn" }, "The recovery code alone recovers this identity" + (r.card_factor ? ", and the archive cannot be opened without it" : "") + ". Have the person write it down and keep it apart from the archive. It is shown only now, and this node does not keep it or the password." + (kept ?" This node keeps the locked archive, so they can sign in here with their name and password." : "")),
      el("button", { class: "act", on: { click: () => out.replaceChildren() } }, "Done")));
  } } }, "Create person");
  return el("fieldset", {}, el("legend", {}, "Add person"),
    el("p", { class: "muted" }, "Create a mesh identity for someone without a phone. They get an address (name part plus six random digits), an archive file to carry, and a recovery code. They sign in here with their name and password, and anywhere else with the file and password."),
    el("p", {}, full, " ", handle, el("span", { class: "muted" }, "-NNNNNN@user.aegis.mesh")),
    el("p", {}, pw, " ", pw2),
    el("p", {}, el("label", {}, list, " List in the directory (the person's choice)"), " ",
      el("label", {}, card, " Also require the recovery code to open the archive"), " ",
      el("label", {}, keep, " Keep the locked archive on this node")),
    go, out);
}
// What to type into a mail program on this computer.
function mailSettings(m) {
  if (!m.enabled) return "";
  const row = (what, value) => [what, el("span", {}, el("code", {}, value), " ", el("button", { class: "act", type: "button", "aria-label": "Copy: " + what, on: { click: () => copyText(String(value)) } }, "Copy"))];
  return el("fieldset", {}, el("legend", {}, "Connect your mail program"),
    el("p", {}, "You can read and write messages in a mail program on this computer. Add an account there with these settings:"),
    table(["", ""], [
      row("Email address", m.address),
      ["User name", "the same address"],
      ["Password", "the one you sign in here with"],
      row("Incoming mail (IMAP) server", m.imap.host), row("IMAP port", m.imap.port),
      row("Outgoing mail (SMTP) server", m.smtp.host), row("SMTP port", m.smtp.port),
      ["Connection security", "None"],
      ["Authentication", "Normal password, also for outgoing mail"]]),
    mailHelp("Thunderbird", ["Choose New Account, Email. Enter your name, the address and the password.",
      "Choose Configure manually, and fill in both servers and ports. Leave the rest as it is.",
      "Choose Re-test, then Done. Thunderbird warns that the servers don't use encryption. That is fine here, because the mail never leaves this computer on its way to the node. Tick I understand the risks, and confirm."]),
    mailHelp("Apple Mail", ["Choose Mail, Add Account, Other Mail Account. Enter your name, the address and the password.",
      "Mail says that it can't verify the account, and shows more fields. Choose IMAP, and fill in both servers.",
      "If Mail can't connect, open Mail, Settings, Accounts, Server Settings. For both servers, turn off Automatically manage connection settings and Use TLS/SSL, fill in the port, and choose Password.",
      "In Settings, Composing, set Message format to Plain Text."]),
    mailHelp("Outlook", ["Use classic Outlook. The new Outlook for Windows can't reach a mail server on your own computer: it fetches mail through Microsoft's servers.",
      "Choose File, Add Account. Enter the address, open Advanced options, tick Let me set up my account manually, and choose Connect, IMAP.",
      "Fill in both servers and ports, and set the encryption method to None for both. Then enter the password.",
      "In File, Options, Mail, set Compose messages in this format to Plain Text."]),
    el("p", { class: "muted" }, "Write plain text: formatted mail, pictures and attachments are refused."));
}
function mailHelp(name, steps) {
  return el("details", {}, el("summary", {}, name), el("ol", {}, steps.map((s) => el("li", {}, s))));
}
// A new node: its owner names it and makes their identity, with the one-time code that
// `am-node open` put in the address.
let setupCode = "";
async function firstRun() {
  const m = /^#setup=([0-9a-f]+)$/.exec(location.hash);
  if (m) { setupCode = m[1]; history.replaceState(null, "", location.pathname); }
  const s = await fetch("/api/v1/setup").then((r) => r.json()).catch(() => ({}));
  $("#setup-note").classList.toggle("hidden", !s.pending);
  if (!s.pending || !setupCode) return false;
  $("#login").classList.add("hidden");
  $("#setup").classList.remove("hidden");
  setupForm(s.node_name || "");
  return true;
}
function setupForm(nodeName) {
  const input = (id, attrs) => el("input", { id, size: 30, ...attrs });
  const full = input("s-full", { autocomplete: "name", autofocus: "" });
  const handle = input("s-handle", { size: 20, autocomplete: "off" });
  let edited = false;
  full.addEventListener("input", () => { if (!edited) handle.value = suggestHandle(full.value); });
  handle.addEventListener("input", () => { edited = handle.value !== ""; });
  const pw = input("s-pw", { type: "password", autocomplete: "new-password" });
  const pw2 = input("s-pw2", { type: "password", autocomplete: "new-password" });
  const node = input("s-node", { value: nodeName, maxlength: 24, autocomplete: "off" });
  const list = el("input", { type: "checkbox" }); list.checked = true;
  const go = el("button", { class: "act", type: "submit" }, "Set up");
  const label = (x, text) => el("label", { for: x.id }, text);
  const form = el("form", {}, el("fieldset", {}, el("legend", {}, "Welcome to AegisMANET"),
    el("p", {}, "This node is running. Say who you are, and it is ready to use."),
    el("div", { class: "formgrid" },
      label(full, "Your name"), el("span", {}, full),
      label(handle, "Your address"), el("span", {}, handle, el("span", { class: "muted" }, "-NNNNNN@user.aegis.mesh, with six digits that the node adds")),
      label(pw, "New password"), el("span", {}, pw, el("span", { class: "muted" }, " at least 8 characters")),
      label(pw2, "Password again"), el("span", {}, pw2),
      label(node, "Name of this node"), el("span", {}, node, el("span", { class: "muted" }, " what other nodes see"))),
    el("p", {}, el("label", {}, list, " List me in the directory, so people who know my name can find my address")),
    go));
  form.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (pw.value !== pw2.value) { showErr("The two passwords differ."); return; }
    go.disabled = true; go.textContent = "Setting up…";
    let d;
    try {
      const r = await fetch("/api/v1/setup", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({
        code: setupCode, full_name: full.value, name: handle.value.trim(), password: pw.value, node_name: node.value, list_in_directory: list.checked }) });
      d = await r.json().catch(() => ({}));
      if (!r.ok) { showErr(r.status === 401 ? "This page is out of date. Open AegisMANET again from the applications." : d.error || r.statusText); return; }
    } catch (x) { showErr("The node does not answer: " + x.message); return; } finally { go.disabled = false; go.textContent = "Set up"; }
    setupCode = ""; token = d.token;
    sessionStorage.setItem("am-token", token);
    await setupDone(d);
  });
  $("#setup").replaceChildren(form);
  full.focus();
}
async function setupDone(d) {
  const mail = await api("GET", "/mail").catch(() => ({}));
  $("#setup").replaceChildren(
    el("fieldset", {}, el("legend", {}, "Ready"),
      el("p", {}, "Your address: ", addressLine(d.address)),
      el("p", {}, el("strong", {}, "Recovery code: "), el("code", {}, d.recovery_code), " ", el("button", { class: "act", on: { click: () => copyText(d.recovery_code) } }, "Copy")),
      el("p", { class: "warn" }, "Write the recovery code down and keep it somewhere safe. It is shown only now. If this computer is lost, the code brings your address back on another one."),
      el("p", {}, el("button", { class: "act", on: { click: () => download(d.file_name, d.archive) } }, "Download my archive"), " ", el("span", { class: "muted" }, "Optional: the file you need to sign in at other nodes. You can also get it later on My identity."))),
    mailSettings(mail),
    el("p", {}, el("button", { class: "act", on: { click: () => { $("#setup").classList.add("hidden"); $("#setup").replaceChildren(); start(); } } }, "Go to my messages")));
  scrollTo(0, 0);
}
// Most archives open with their password alone. One made with "Also require the recovery
// code" needs the code too; the field for it shows only once the node says so.
const CARD_NEEDED = "This archive was made to open only with its recovery code as well as its password. Type the code from the recovery card.";
function cardField(label) {
  const input = el("input", { size: 30, placeholder: "recovery code", autocomplete: "off", "aria-label": label });
  const row = el("p", { class: "hidden" }, input, " ", el("span", { class: "muted" }, "This archive also needs its recovery code."));
  return {
    row,
    value: () => (row.classList.contains("hidden") ? "" : input.value.trim()),
    clear: () => { input.value = ""; },
    failed: (e) => { if (e && e.needsCard) { row.classList.remove("hidden"); input.focus(); } },
  };
}
// Hand the node an archive file to keep: `path` is /persons/me/archive (your own) or
// /people/archive (an admin, for someone at the desk who types their password).
function archiveForm(legend, help, path, label, done) {
  const file = el("input", { type: "file", "aria-label": legend + ": archive file" });
  const pw = el("input", { type: "password", size: 24, placeholder: "the archive's password", autocomplete: "off", "aria-label": legend + ": password" });
  const card = cardField(legend + ": recovery code");
  const go = el("button", { class: "act", on: { click: async () => {
    const f = file.files[0];
    if (!f) { showErr("Choose the archive file."); return; }
    const bytes = new Uint8Array(await f.arrayBuffer());
    let bin = ""; for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    const body = { archive: btoa(bin), password: pw.value };
    if (card.value()) body.card = card.value();
    go.disabled = true;
    let r;
    try { r = await api("POST", path, body); } catch (e) { card.failed(e); return; } finally { go.disabled = false; }
    file.value = ""; pw.value = ""; card.clear();
    showOk("This node keeps the archive of " + r.address + ": sign in here with that name and password");
    done(r);
  } } }, label);
  return el("fieldset", {}, el("legend", {}, legend), el("p", { class: "muted" }, help),
    el("p", {}, file), el("p", {}, pw), card.row, go);
}

// Change the password of the archive this node keeps for the signed-in person.
function passwordForm() {
  const old = el("input", { type: "password", size: 24, placeholder: "current password", autocomplete: "current-password", "aria-label": "Current password" });
  const pw = el("input", { type: "password", size: 24, placeholder: "new password (8+ characters)", autocomplete: "new-password", "aria-label": "New password" });
  const pw2 = el("input", { type: "password", size: 20, placeholder: "new password again", autocomplete: "new-password", "aria-label": "New password again" });
  const card = cardField("Recovery code for the password change");
  const out = el("div", { role: "status" });
  const go = el("button", { class: "act", on: { click: async () => {
    if (pw.value !== pw2.value) { showErr("The two new passwords differ."); return; }
    const body = { old: old.value, new: pw.value };
    if (card.value()) body.card = card.value();
    go.disabled = true;
    let r;
    try { r = await api("POST", "/persons/me/password", body); }
    catch (e) { card.failed(e); return; } finally { go.disabled = false; }
    old.value = pw.value = pw2.value = ""; card.clear();
    const save = () => download(r.file_name, r.archive);
    save();
    showOk("Password changed for the archive kept here");
    out.replaceChildren(el("p", {}, "Your archive with the new password, " + r.file_name + ", has downloaded ",
      el("button", { class: "act", on: { click: save } }, "Download again"),
      ". Replace every copy of your old file with it: the old file still opens with the old password. " +
      "Other nodes that keep a copy of your archive keep the old password until you change it there too. " +
      "A boarding pass printed with your old password still opens with it: if that password leaked, print a new pass, which revokes the old one."));
  } } }, "Change password and download");
  return el("fieldset", {}, el("legend", {}, "Password"),
    el("p", { class: "muted" }, "Changes the password of the copy of your archive kept on this node, then downloads it with the new password, so you can replace the file you carry."),
    el("p", {}, old, " ", pw, " ", pw2), card.row, go, out);
}

// Download the archive this node keeps for the signed-in person (still locked by their
// password), to carry or to keep somewhere safe.
function downloadForm() {
  const pw = el("input", { type: "password", size: 24, placeholder: "your password", autocomplete: "current-password", "aria-label": "Password for the download" });
  const card = cardField("Recovery code for the download");
  const go = el("button", { class: "act", on: { click: async () => {
    const body = { password: pw.value };
    if (card.value()) body.card = card.value();
    go.disabled = true;
    let r;
    try { r = await api("POST", "/persons/me/archive/download", body); } catch (e) { card.failed(e); return; } finally { go.disabled = false; }
    pw.value = ""; card.clear();
    download(r.file_name, r.archive);
    showOk("Downloaded " + r.file_name + ": keep it somewhere safe, apart from your recovery code");
  } } }, "Download my archive");
  pw.addEventListener("keydown", (e) => { if (e.key === "Enter") go.click(); });
  return el("fieldset", {}, el("legend", {}, "Download my archive"),
    el("p", { class: "muted" }, "Get a copy of the archive this node keeps for you, as an .aegis file. It stays locked by your password. Keep it on a USB stick or another device: with it you can sign in at any node, or print a boarding pass."),
    el("p", {}, pw), card.row, go);
}

// Everyone this node knows: its admin, and people who signed in or were created here.
// Admins list or unlist them, rename them, give or take admin rights, or forget them.
// A gateway can know thousands, so only one page of rows is drawn, and a change redraws
// its own row, leaving the search and the page as they were.
const PEOPLE_PER_PAGE = 25;
const PEOPLE_SHOW = {
  all: ["Everyone", () => true],
  admins: ["Admins", (e) => e.admin],
  listed: ["Listed", (e) => e.listed],
  unlisted: ["Not listed", (e) => !e.listed],
  kept: ["Archive kept here", (e) => e.kept],
};
// Lower case and without accents, so that "lopez" finds "López".
const plain = (t) => t.normalize("NFD").replace(/\p{M}/gu, "").toLowerCase();
function personRow(e, forgotten) {
  const row = el("tr");
  const lb = el("input", { type: "checkbox", "aria-label": "Listed: " + e.address }); lb.checked = e.listed;
  if (e.node_admin) { lb.disabled = true; lb.title = "The node's own admin is never listed."; }
  const adm = el("input", { type: "checkbox", "aria-label": "Admin: " + e.address }); adm.checked = e.admin;
  if (e.node_admin || (me.person && me.person.identity_id === e.identity_id)) { adm.disabled = true; adm.title = e.node_admin ? "The node's own admin." : "You cannot remove your own admin rights."; }
  // Send a ticked or cleared box; put it back if the node refuses.
  const toggle = (box, key, path, yes, no) => box.addEventListener("change", async () => {
    const on = box.checked;
    box.disabled = true;
    try { await api("PUT", path + e.identity_id, { [key]: on }); e[key] = on; showOk((on ? yes : no) + e.address); }
    catch { box.checked = !on; } finally { box.disabled = false; }
  });
  toggle(lb, "listed", "/directory/entries/", "Listed ", "Unlisted ");
  toggle(adm, "admin", "/people/", "Admin rights given to ", "Admin rights taken from ");
  const name = el("div", { class: "name" });
  const button = (text, click) => el("button", { type: "button", class: "act", "aria-label": text + ": " + e.address, on: { click } }, text);
  const rename = button("Rename", () => {
    const f = el("input", { value: e.full_name || "", size: 22, "aria-label": "Full name for " + e.address });
    const save = async () => {
      const full_name = f.value.trim();
      try { await api("PUT", "/directory/entries/" + e.identity_id, { full_name }); } catch { return; }
      e.full_name = full_name; showOk("Saved"); view(); rename.focus();
    };
    const cancel = () => { view(); rename.focus(); };
    f.addEventListener("keydown", (k) => { if (k.key === "Enter") save(); if (k.key === "Escape") cancel(); });
    name.replaceChildren(f, " ", el("button", { type: "button", class: "act", on: { click: save } }, "Save"), " ", el("button", { type: "button", class: "act", on: { click: cancel } }, "Cancel"));
    f.focus();
  });
  const view = () => name.replaceChildren(e.node_admin ? "This node's admin" : e.full_name || el("span", { class: "muted" }, "No name given"));
  view();
  const forget = button("Forget", async () => {
    if (!confirm("Forget " + e.address + " at this node? Their directory entry, kept archive and admin rights here go, and they are signed out. They can sign in again with their archive file.")) return;
    try { await api("DELETE", "/people/" + e.identity_id); } catch { return; }
    showOk("Forgot " + e.address); forgotten(e);
  });
  const where = e.node_admin ? "" : e.via ? el("span", { title: "Signed in at another node; it reached this one over the mesh." }, nodeRef(e.via, "node ")) : "here";
  row.append(...[[name, el("code", {}, e.address)], lb, adm, e.kept ? "yes" : "", where,
    e.seen_min ? new Date(e.seen_min * 60000).toLocaleDateString() : "",
    el("span", { class: "acts" }, button("Copy", () => copyText(e.address)), e.node_admin ? null : [rename, forget])].map((c) => el("td", {}, c)));
  return row;
}
async function peopleTable(box, ctx) {
  const [es] = await Promise.all([api("GET", "/people"), loadNames()]);
  if (ctx.stale()) return;
  let page = 0;
  const search = el("input", { type: "search", size: 28, placeholder: "search by name or address", "aria-label": "Search people" });
  const pick = (label, options) => el("select", { "aria-label": label }, options.map(([v, t]) => el("option", { value: v }, t)));
  const which = pick("Show", Object.entries(PEOPLE_SHOW).map(([k, [t]]) => [k, t]));
  const order = pick("Sort by", [["seen", "Last seen"], ["name", "Name"]]);
  const body = el("tbody"), count = el("span", { class: "muted", role: "status" }), at = el("span");
  const step = (text, by) => el("button", { type: "button", class: "act", on: { click: () => { page += by; draw(); box.scrollIntoView({ block: "start" }); } } }, text);
  const prev = step("Previous", -1), next = step("Next", 1);
  const pager = el("div", { class: "toolbar" }, prev, at, next);
  const sortName = (e) => plain(e.full_name || e.address);
  // The words of the search may be in any order ("smith jane").
  const found = () => {
    const words = plain(search.value).split(/\s+/).filter(Boolean);
    const some = es.filter((e) => {
      if (!PEOPLE_SHOW[which.value][1](e)) return false;
      const text = words.length ? plain((e.full_name || "") + " " + e.address) : "";
      return words.every((w) => text.includes(w));
    });
    if (order.value === "seen") return some; // As the node sends them.
    const keyed = some.map((e) => [sortName(e), e]);
    keyed.sort(([a, x], [b, y]) => !!y.node_admin - !!x.node_admin || (a < b ? -1 : a > b ? 1 : 0));
    return keyed.map(([, e]) => e);
  };
  function draw() {
    const all = found(), pages = Math.max(1, Math.ceil(all.length / PEOPLE_PER_PAGE));
    page = Math.min(Math.max(page, 0), pages - 1);
    const from = page * PEOPLE_PER_PAGE;
    const shown = all.slice(from, from + PEOPLE_PER_PAGE);
    body.replaceChildren(...(shown.length ? shown.map((e) => personRow(e, (x) => { es.splice(es.indexOf(x), 1); draw(); }))
      : [el("tr", {}, el("td", { colspan: 7, class: "muted" }, "Nobody matches."))]));
    count.textContent = (all.length === es.length ? "" : all.length.toLocaleString() + " of ") + es.length.toLocaleString() + (es.length === 1 ? " person" : " people");
    at.textContent = "Page " + (page + 1) + " of " + pages.toLocaleString();
    prev.disabled = page === 0; next.disabled = page === pages - 1;
    pager.classList.toggle("hidden", pages < 2);
  }
  const again = () => { page = 0; draw(); };
  search.addEventListener("input", again); which.addEventListener("change", again); order.addEventListener("change", again);
  draw();
  box.replaceChildren(el("h3", {}, "People"),
    el("p", {}, el("span", { class: "muted" }, "Everyone who signed in here or was created here in the last 30 days. "),
      helpTip("More about this list",
        "On a gateway the list also has people who signed in at nodes off the backbone, whose sign-in reached it over the mesh by whatever links joined them (LAN, Wi-Fi, radio or other nodes).",
        "Listed: people can find this person's address by name. It is the person's choice; as an administrator you can change it for them, for example when they cannot come back. On a node that is not a gateway your listing changes stay on this node.",
        "Admin: rights on this node only. Responder rights come from a credential the person carries, not from here.",
        "Archive kept: this node keeps their locked archive, so they can sign in here with their name and password.")),
    el("div", { class: "toolbar" }, search, el("label", {}, "Show ", which), el("label", {}, "Sort by ", order), count),
    el("table", { class: "people" }, el("thead", {}, el("tr", {}, ["Person", "Listed", "Admin", "Archive kept", "Signed in at", "Last seen", ""].map((h) => el("th", {}, h)))), body),
    pager);
}

// This node's name on the Status page; an admin can rename it in place. The new name
// reaches neighbours on LAN, Wi-Fi, BLE and backbone links at once; it is never sent on
// long-range radio links, to save airtime.
function nodeName(s) {
  const box = el("span");
  const view = () => box.replaceChildren(s.name, ...(me.admin ? [" ", el("button", { class: "act", on: { click: edit } }, "Rename")] : []));
  const edit = () => {
    const f = el("input", { value: s.name, size: 24, maxlength: 24, "aria-label": "Node name" });
    const save = async () => {
      try { s.name = (await api("PUT", "/node/name", { name: f.value })).name; }
      catch { return; }
      showOk("Renamed. Save the configuration to keep the name after a restart."); showNodeName(s.name); refreshSaved(); view();
    };
    f.addEventListener("keydown", (k) => { if (k.key === "Enter") save(); if (k.key === "Escape") view(); });
    box.replaceChildren(f, " ", el("button", { class: "act", on: { click: save } }, "Save"), " ", el("button", { class: "act", on: { click: view } }, "Cancel"),
      el("div", { class: "muted" }, "Short and descriptive, such as Clinic north or Fire station 3: at most 24 characters. Neighbours on LAN, Wi-Fi, BLE and the backbone see it; it is not sent over long-range radio."));
    f.focus(); f.select();
  };
  view();
  return box;
}
// The router's open and opening contacts, one row per node.
function neighbours(r) {
  const by = new Map();
  for (const c of r.contacts) {
    const x = by.get(c.peer) || { carriers: [], open: false, last: Infinity, leaf: false };
    x.carriers.push(c.carrier); x.open ||= c.state === "open"; x.last = Math.min(x.last, c.last_heard_s); x.leaf ||= c.peer_is_leaf;
    by.set(c.peer, x);
  }
  if (!by.size) return el("p", { class: "muted" }, "None. Nodes appear here when a link reaches them.");
  return el("div", {}, table(["Node", "Carriers", "State", "Last heard"], [...by].map(([id, x]) => [nodeRef(id), x.carriers.join(", "),
      el("span", { class: x.open ? "ok" : "warn" }, (x.open ? "open" : "opening") + (x.leaf ? " (leaf)" : "")), dur(x.last) + " ago"])),
    el("p", { class: "muted" }, "Names come from each node's admin, at discovery on LAN, Wi-Fi, BLE and backbone links. A node met only over long-range radio shows its id."));
}

// ---- packet radio SSIDs ----
// The SSID is each packet radio's own, kept in its driver settings, so that several nodes
// can use one callsign. Older settings may have it at the end of an unused `callsign`.
const packetRadios = (drv) => drv.instances.filter((i) => i.kind === "kiss" && i.config.profile === "amateur-tnc")
  .map((i) => ({ name: i.name, driver: i, ssid: Number(i.config.ssid ?? /-(\d+)$/.exec(i.config.callsign || "")?.[1] ?? 0) }));
const packetAddress = (am, ssid) => am.home_call + (ssid ? "-" + ssid : "");
function ssidPicker(x, label) {
  const pick = el("select", label, Array.from({ length: 16 }, (_, n) => {
    const o = el("option", { value: String(n) }, n ? String(n) : "None"); if (n === x.ssid) o.selected = true; return o; }));
  // Restarts the radio's link, so only where it changed. Returns whether it did.
  const save = async () => {
    const ssid = Number(pick.value), i = x.driver;
    if (ssid === x.ssid) return false;
    const config = { ...i.config };
    delete config.callsign; delete config.ssid;
    if (ssid) config.ssid = ssid;
    await api("PUT", "/drivers/" + encodeURIComponent(i.name), { name: i.name, kind: i.kind, enabled: i.enabled, config });
    return true;
  };
  return { pick, save };
}
const ssidHelp = () => helpTip("What is the SSID?",
  "The SSID is a number from 1 to 15 sent after your callsign, as in N0CALL-1. It shows which of your radios sent a packet.",
  "Use it if you have more than one radio on the air under the same callsign, whether on separate nodes or on one computer. Give each radio a different number.",
  "It is optional. If you have only one radio on the air, leave it at None. Nodes tell each other apart without it.",
  "It is kept on this node and does not go with you to other nodes.");

let freqProfile = null; // the profile the Frequencies page shows, kept across reloads of it

// ---- receive volume ----
// Where a level sits on the bar, in percent. Loudness is logarithmic: even steps on the bar
// are even steps of the radio's volume.
const barAt = (level, a) => 100 * Math.min(1, Math.max(0, Math.log(level / a.quiet * 2) / Math.log(a.full / a.quiet * 2)));
const VOLUME = {
  quiet: ["muted", "Nothing heard", "Check that the radio is on, its volume is up and its squelch is open. If it still shows nothing, check the cable and the sound card chosen above. On a Mac, also allow the microphone for the program that runs the node."],
  low: ["warn", "Too quiet", "Turn the radio's volume up slowly until the marker is in the green range."],
  good: ["ok", "Good", "Leave the radio's volume where it is."],
  high: ["warn", "Too loud", "Turn the radio's volume down slowly until the marker is in the green range."],
  clipping: ["bad", "Far too loud", "The sound card's input is overloaded. Turn the radio's volume down until the marker is in the green range."],
};
// One radio's level bar and gain, on the sound card chosen for it. These act at once, so
// that the operator sees the effect while turning the knob; they are not part of the page's
// changes. `staged` says what a card chosen but not applied yet means for the bar.
function volumeMeter(name, ro, staged = () => "") {
  const box = el("div", { class: "volume" }), title = () => el("p", {}, el("strong", {}, "Receive volume"));
  let last = null, seen = null, busyGain = false, shownFor = null, parts = null;
  const path = "/audio/" + encodeURIComponent(name);
  const refresh = async () => { update(await api("GET", "/audio")); };
  const build = (r, a) => {
    const zone = (from, to, cls) => { const z = el("div", { class: cls }); z.style.left = barAt(from, a) + "%"; z.style.width = barAt(to, a) - barAt(from, a) + "%"; return z; };
    const pip = el("div", { class: "pip hidden" }), peak = el("div", { class: "peak hidden" });
    const bar = el("div", { class: "vbar", role: "meter", "aria-label": "Receive volume of " + name, "aria-valuemin": "0", "aria-valuemax": String(a.full) },
      zone(a.low, a.high, "zone"), zone(a.high * 2, a.full, "zone over"), peak, pip);
    const mark = (at) => { const t = el("span", {}, String(at)); t.style.left = barAt(at, a) + "%"; return t; };
    const word = el("strong"), hint = el("span"), number = el("span", { class: "muted" });
    const range = el("input", { type: "range", min: "0", max: "100", step: "1", "aria-label": "Input gain of " + name });
    const gainText = el("span", { class: "muted" });
    range.addEventListener("input", () => { busyGain = true; gainText.textContent = range.value + "%"; });
    range.addEventListener("change", async () => {
      try { await api("PUT", path + "/gain", { gain: Number(range.value) / 100 }); } catch { /* shown by api() */ }
      busyGain = false; refresh().catch(() => {});
    });
    const auto = el("input", { type: "checkbox" }); auto.disabled = ro;
    auto.addEventListener("change", async () => {
      try { await api("PUT", path, { input: last.input, name: last.name, auto_gain: auto.checked }); } catch { /* shown by api() */ }
      refresh().catch(() => {});
    });
    const gain = el("div", { class: "toolbar" }, el("label", {}, "Input gain ", range), gainText,
      el("label", { title: "The node changes the gain slowly, only while it hears something, to keep the marker in the green range." }, auto, " Adjust the gain automatically"));
    const noGain = el("p", { class: "muted" }, "The node cannot set a gain on this sound card. Use the radio's volume.");
    const note = el("p", { class: "muted" });
    parts = { pip, peak, bar, word, hint, number, range, gainText, auto, gain, noGain, note };
    box.replaceChildren(title(), el("div", { class: "vscale" }, bar, el("div", { class: "ticks", "aria-hidden": "true" }, mark(a.low), mark(a.high))),
      el("p", {}, word, " ", number, " ", hint), gain, noGain, note);
  };
  function update(a) {
    const r = a.radios[name] || null;
    const key = r ? r.input : staged();
    seen = a;
    if (key !== shownFor) {
      shownFor = key;
      if (r) build(r, a);
      else {
        parts = null;
        box.replaceChildren(...(ro ? [] : [title(), el("p", { class: "muted" }, staged() || "To see how loud the radio comes in, choose its sound card above. The node only measures the volume. It does not keep the sound.")]));
      }
    }
    last = r;
    if (!r) return;
    const p = parts, on = r.listening && r.level != null;
    p.note.textContent = staged();
    const place = (e, level) => { e.classList.toggle("hidden", !on || level < a.quiet / 2); e.style.left = barAt(Math.max(level || 0, 0.1), a) + "%"; };
    place(p.pip, r.level); place(p.peak, r.peak);
    const limit = r.gain == null ? "" : r.gain <= 0.01 && (r.verdict === "high" || r.verdict === "clipping") ? " The input gain is already at its lowest."
      : r.gain >= 0.99 && r.verdict === "low" ? " The input gain is already at its highest." : "";
    const [cls, word, hint] = on ? VOLUME[r.verdict] : ["warn", "Not measured", (r.detail[0] || "").toUpperCase() + r.detail.slice(1) + "."];
    p.word.className = cls; p.word.textContent = word;
    p.number.textContent = on ? "Level " + Math.round(r.level) + ", aim for " + a.low + " to " + a.high + "." : "";
    p.hint.textContent = hint + (on ? limit : "");
    if (on) p.bar.setAttribute("aria-valuenow", String(Math.round(r.level))); else p.bar.removeAttribute("aria-valuenow");
    p.bar.setAttribute("aria-valuetext", on ? Math.round(r.level) + ", " + word : word);
    p.gain.classList.toggle("hidden", r.gain == null);
    p.noGain.classList.toggle("hidden", r.gain != null || !on);
    p.auto.checked = r.auto_gain;
    p.range.disabled = ro || r.auto_gain;
    if (r.gain != null && !busyGain && document.activeElement !== p.range) p.range.value = String(Math.round(r.gain * 100));
    if (r.gain != null && !busyGain) p.gainText.textContent = Math.round(r.gain * 100) + "%";
  }
  return { box, update, redraw: () => { if (seen) update(seen); } };
}
const views = {
  async status(v) {
    const [s, r] = await Promise.all([api("GET", "/status"), api("GET", "/router").catch(() => null)]);
    learnNames(r); showNodeName(s.name);
    v.replaceChildren(table(["", ""], [
      ["Node", nodeName(s)], ["Node id", el("code", {}, s.node_id)], ["Version", s.version], ["Up", dur(s.uptime_s)],
      ["Profile", [s.profile + " / " + s.mesh_mode, " ", pageLink("policy", "change")]],
      ["Links up", [String(s.links), " ", pageLink("links", "details")]],
      ["Policy", [s.components.policy, " ", pageLink("router", "change")]], ["Forwarder", [s.components.forwarder, " ", pageLink("router", "change")]], ["Store", s.components.store],
      ["Amateur mode", s.amateur_mode ? "on, " + s.callsign + " (declared " + new Date(s.licence_declared_ms).toLocaleString() + ")" : "off"],
      ["Operation", [s.attended ? "attended" : "unattended", " ", pageLink("policy", "change")]],
      ["Radio silence", s.radio_silence ? el("span", { class: "bad" }, "ordered: no radio link transmits") : "no"],
    ].concat(r && r.gateways ? [["Internet gateways", [gatewaySummary(r), " ", pageLink("gateways", "details and map")]]] : [])));
    if (r) v.append(el("h3", {}, "Nodes in contact"), neighbours(r));
  },
  // Internet gateways: the ones heard nearby, the gateway map, and (on a gateway) what
  // another gateway needs to connect to this one.
  async gateways(v, ctx) {
    const [s, r] = await Promise.all([api("GET", "/status"), api("GET", "/router").catch(() => null)]);
    learnNames(r);
    if (!r) { v.replaceChildren(el("p", {}, "The active forwarder has no status to show. Choose the 'dtn' forwarder on the ", pageLink("router", "Router page"), ".")); return; }
    const heard = el("div", {}, gatewayTable(r));
    v.replaceChildren(el("h3", {}, "Gateways heard nearby"), heard);
    const map = el("div", {});
    const drawMap = (x) => { if (x.backbone && x.backbone.map) map.replaceChildren(el("h3", {}, "Gateway map"), gatewayMap(x.backbone.map, x.gateways)); };
    drawMap(r); v.append(map);
    if (r.backbone && me.admin) v.append(nodePlace(r.backbone));
    if (r.backbone && r.backbone.driver) v.append(invitations());
    if (r.backbone && r.backbone.driver) v.append(thisGateway(s, r));
    else if (s.gateway) v.append(el("p", { class: "muted" }, "Designated a gateway, but no backbone driver is running: add one on the ", pageLink("drivers", "Drivers page"), " to connect to other gateways. Node key ", el("code", {}, s.node_key), "."));
    // The list, and the map when another gateway comes or goes, or one moves: it may be
    // zoomed. The peer block may be selected, so it stays.
    const drawn = (x) => JSON.stringify(((x.backbone && x.backbone.map && x.backbone.map.gateways) || []).map((g) => [g.node_id, g.home]).sort());
    let last = drawn(r);
    every(ctx, 5000, async () => {
      const now = await api("GET", "/router");
      if (ctx.stale() || !now) return;
      learnNames(now);
      heard.replaceChildren(gatewayTable(now));
      if (drawn(now) !== last || !map.querySelector("svg")) { last = drawn(now); drawMap(now); }
    });
  },
  async links(v) {
    const [ls, r] = await Promise.all([api("GET", "/links"), api("GET", "/router").catch(() => null)]);
    learnNames(r);
    // Peers heard comes from the forwarder; a forwarder with no status leaves the column out.
    const heard = r ? new Map(r.links.map((l) => [l.id, l.peers])) : null;
    const peers = (id) => { const p = heard.get(id) || []; return p.length ? p.map((x) => nodeRef(x)).flatMap((e, i) => i ? [", ", e] : [e]) : el("span", { class: "muted" }, "none"); };
    v.replaceChildren(table(["Link", "Interface", "Carrier", "Direction", "MTU", "Transmit", "Why restricted"].concat(heard ? ["Peers heard"] : []),
      ls.map((l) => [l.id, l.caps.interface, l.caps.carrier, l.caps.direction, l.caps.mtu,
        el("span", { class: l.envelope.may_transmit ? "ok" : "bad" }, l.envelope.may_transmit ? "yes" : "no"),
        l.envelope.reasons.join("; ")].concat(heard ? [peers(l.id)] : []))));
    // Operator transmit controls (issue 72): they take effect at once and survive a restart.
    if (me.admin) {
      const ctl = await api("GET", "/radio-silence");
      const slotted = new Set(r ? r.links.filter((l) => l.slot && l.slot.count).map((l) => l.id) : []);
      const act = (label, fn) => el("button", { class: "act", on: { click: async () => { await fn(); show("links", true); } } }, label);
      v.append(el("h3", {}, "Transmit controls"),
        el("p", {}, act(ctl.silence ? "Lift radio silence" : "Radio silence: stop all radio transmission",
          () => api("PUT", "/radio-silence", { on: !ctl.silence }))),
        el("p", { class: "muted" }, "Radio silence stops every radio link (licence-free, amateur, Bluetooth) and drops what waits in their queues; receiving goes on. A link set to receive only does the same for that link alone. Both stay in force after a restart."),
        table(["Link", "Queue", "", "", "", ""], ls.map((l) => {
          const held = ctl.receive_only.includes(l.id);
          return [l.id, l.queue.units + " units" + (l.queue.oldest_ms ? ", oldest " + dur(Math.round((Date.now() - l.queue.oldest_ms) / 1000)) : ""),
            act(held ? "Transmit again" : "Receive only", () => api("PUT", "/links/" + encodeURIComponent(l.id) + "/transmit", { enabled: held })),
            act("Flush queue", () => api("POST", "/links/" + encodeURIComponent(l.id) + "/flush")),
            act("Ident now", () => api("POST", "/links/" + encodeURIComponent(l.id) + "/ident")),
            slotted.has(l.id) ? act("Calling channel", () => api("POST", "/links/" + encodeURIComponent(l.id) + "/calling-channel")) : ""];
        })));
    }
    if (me.admin) v.append(el("p", { class: "muted" }, "A node across a router or a VPN tunnel is not discovered. Add it by address on the ",
      pageLink("drivers", "Drivers page"), ", under Peers by address."));
  },
  async drivers(v, ctx) {
    const [d] = await Promise.all([api("GET", "/drivers"), loadNames()]);
    const blank = JSON.stringify({ name: "sim1", kind: "sim", enabled: true, config: { medium: "lab" } }, null, 2);
    const body = (i) => ({ name: i.name, kind: i.kind, enabled: i.enabled, config: i.config });
    const autoOn = new Set(d.kinds.filter((k) => k.auto).map((k) => k.kind));
    // Staged state: enabled choices, removals, and the editor's text against what was loaded.
    const toggled = new Map(); const removed = new Set();
    const statusCells = new Map(); // instance -> redraw its state and detail
    let editing = null, loaded = blank;
    const ta = el("textarea", { rows: 10, spellcheck: "false" }); ta.value = blank;
    const legend = el("legend", {});
    // The form for a new driver, or for one from the table. Out of sight until it is needed.
    const form = el("fieldset", { class: "hidden" }, legend,
      el("p", { class: "muted" }, "Check the name and the settings, then press Apply or Apply and Save at the bottom of the page."), ta,
      el("button", { class: "act", type: "button", on: { click: () => { load(null, blank, true); form.classList.add("hidden"); } } }, "Cancel"));
    const label = () => { legend.textContent = editing ? "Edit driver '" + editing + "' (JSON)" : "New driver (JSON)"; };
    const load = (name, text, fresh) => { editing = name; ta.value = text; loaded = fresh ? text : blank; label(); updateBar(); };
    const open = (name, text, fresh) => {
      if (ta.value !== loaded && !confirm("Discard the edits in the driver editor?")) return;
      load(name, text, fresh); form.classList.remove("hidden"); ta.setSelectionRange(0, 0); ta.scrollTop = 0; ta.scrollIntoView({ block: "center", behavior: "smooth" }); ta.focus();
    };
    ta.addEventListener("input", updateBar);
    label();
    const rows = d.instances.map((i) => {
      const on = el("select", { "aria-label": "enable " + i.name },
        [["auto", "Auto (" + (autoOn.has(i.kind) ? "on" : "off") + ")"], ["true", "On"], ["false", "Off"]].map(([value, text]) => el("option", { value }, text)));
      on.value = String(i.enabled); on.disabled = !me.admin;
      on.addEventListener("change", () => {
        const want = on.value === "auto" ? "auto" : on.value === "true";
        if (want === i.enabled) toggled.delete(i.name); else toggled.set(i.name, want);
        on.classList.toggle("changed", toggled.has(i.name)); updateBar();
      });
      const rm = el("button", { class: "act" }, "Remove");
      const st = el("span"), det = el("span");
      const setStatus = (x) => { st.className = x.state === "running" ? "ok" : x.state === "failed" ? "bad" : "warn"; st.textContent = x.state; det.textContent = x.detail; };
      setStatus(i.status); statusCells.set(i.name, setStatus);
      const tr = [i.name, i.kind, on, st, det, me.admin ? el("div", { class: "rowacts" }, el("button", { class: "act", on: { click: () => open(i.name, JSON.stringify(body(i), null, 2), true) } }, "Edit"), rm) : ""];
      rm.addEventListener("click", () => {
        if (removed.has(i.name)) removed.delete(i.name); else removed.add(i.name);
        rm.textContent = removed.has(i.name) ? "Undo remove" : "Remove";
        rm.closest("tr").classList.toggle("removed", removed.has(i.name)); updateBar();
      });
      return tr;
    });
    const peers = peerSection(d), tncs = me.admin ? await tncSection(d) : null;
    // Everyone sees how loud the radios come in; only an admin can change anything.
    const levels = me.admin ? [] : d.instances.filter(hearsSound).map((i) => ({ name: i.name, meter: volumeMeter(i.name, true) }));
    if (ctx.stale()) return;
    if (me.admin) setPending({
      dirty: () => toggled.size > 0 || removed.size > 0 || ta.value !== loaded || peers.dirty() || tncs.dirty(),
      plan: () => {
        const plan = [];
        let edited = null;
        if (ta.value !== loaded) {
          try { edited = JSON.parse(ta.value); } catch (e) { throw new Error("Driver editor: not valid JSON: " + e.message); }
        }
        peers.check(edited);
        tncs.check(edited);
        const viaPeers = new Set([...peers.changed(), ...tncs.handled()]);
        for (const n of removed) plan.push({ method: "DELETE", path: "/drivers/" + encodeURIComponent(n) });
        for (const [n, en] of toggled) {
          if (removed.has(n) || viaPeers.has(n) || (edited && edited.name === n)) continue;
          plan.push({ method: "PUT", path: "/drivers/" + encodeURIComponent(n), body: { ...body(d.instances.find((i) => i.name === n)), enabled: en } });
        }
        if (edited) {
          if (editing && editing === edited.name) plan.push({ method: "PUT", path: "/drivers/" + encodeURIComponent(editing), body: edited });
          else plan.push({ method: "POST", path: "/drivers", body: edited });
        }
        return [...plan, ...peers.plan(body, toggled, removed), ...tncs.plan(toggled, removed)];
      },
    });
    // Attached-device detection: Use puts a suggestion in the editor as a new driver.
    const found = el("div");
    const detect = async () => {
      found.replaceChildren(el("p", { class: "muted" }, "Looking…"));
      const ds = await api("GET", "/drivers/detect");
      if (!ds.length) { found.replaceChildren(el("p", { class: "muted" }, "Nothing found. Plug the radio or TNC in and try again.")); return; }
      // What a driver from the table already has: its port, its push-to-talk line or its address.
      const usedBy = (x) => d.instances.find((i) => { const c = i.config || {}; return [c.link?.path, c.link?.address, c.tnc?.ptt?.port].includes(x.port || x.detail); });
      const cls = { likely: "ok", possible: "warn", unlikely: "muted" };
      found.replaceChildren(table(["Device", "Where", "Match", "Note", ""], ds.map((x) => [x.label, x.detail,
        el("span", { class: cls[x.confidence] }, x.confidence), x.note || "",
        usedBy(x) ? el("span", { class: "muted" }, "used by " + usedBy(x).name) : x.driver ? el("button", { class: "act", on: { click: () => open(null, JSON.stringify(x.driver, null, 2), false) } }, "Use") : ""])));
    };
    const names = new Set(d.instances.map((i) => i.name));
    let radio = "tnc"; for (let n = 2; names.has(radio); n++) radio = "tnc-" + n;
    const way = (name, f, ...when) => [el("div", {}, el("button", { class: "act", type: "button", on: { click: f } }, name)), el("div", {}, when)];
    const addSection = el("fieldset", {}, el("legend", {}, "Add a driver"),
      el("p", {}, "A driver connects this node to one radio or one network. Those in the table at the top of this page are set up already and need nothing from here."),
      el("p", {}, "To add another, choose how to start. Each way fills in a form for you to check, and nothing is added until you press Apply."),
      el("div", { class: "formgrid" },
        way("Find what is plugged in", detect, "For a TNC, or a radio with one built in, that is connected to this computer. It looks at the USB and serial ports, and for a Direwolf that you started yourself.", found),
        way("Add a radio with a TNC", () => open(null, JSON.stringify({ name: radio, kind: "kiss", enabled: false, config: { link: { type: "tcp", address: DEFAULT_KISS }, profile: "amateur-tnc" } }, null, 2), false),
          "For a radio on a sound card, such as with a Digirig, or a TNC on the network. The radio is added switched off. After you press Apply, choose its TNC type under Radios and their TNCs, then enable it."),
        way("Write it by hand", () => open(null, blank, true), "For anything else, if you know the driver's settings. The form starts with a simulated radio as an example. For a network interface, press Use beside it under This computer's network hardware instead.")));
    v.replaceChildren(
      table(["Instance", "Kind", "Enabled", "State", "Detail", ""], rows),
      el("p", { class: "muted" }, "Auto runs the drivers that need no setup: the local network, on every interface that has an address, and Bluetooth. The others are off until you switch them on. On and Off are your own choice, whatever the node would do by itself."),
      ...(me.admin ? [tncs.section] : levels.map((x) => el("fieldset", { class: "level" }, el("legend", {}, x.name), x.meter.box))),
      me.admin ? peers.section : "",
      me.admin ? addSection : "",
      me.admin ? form : "",
      el("h3", {}, "Driver kinds in this build"),
      table(["Kind", "Interface", "Auto", ""], d.kinds.map((k) => [k.kind, k.interface, k.auto ? "on" : "off", k.summary])));
    if (me.admin) v.append(...hostHardware(await api("GET", "/interfaces"), d.instances, open));
    if (me.admin) every(ctx, 3000, () => api("GET", "/drivers").then((x) => {
      for (const i of x.instances) statusCells.get(i.name)?.(i.status);
      peers.refresh(x.instances);
    }));
    const meters = me.admin ? tncs.meters : levels.map((x) => x.meter);
    if (meters.length) (async () => {
      // Fast enough to follow the knob; slower where nothing is measured.
      while (!ctx.stale()) {
        let live = false;
        if (!document.hidden) {
          const a = await api("GET", "/audio").catch(() => null);
          if (ctx.stale()) return;
          if (a) { for (const m of meters) m.update(a); live = Object.keys(a.radios).length > 0; }
        }
        await sleep(live ? 200 : 2000);
      }
    })();
  },
  // Radio Policy: the mode profile, emergencies, amateur mode and unattended operation.
  async policy(v, ctx) {
    const [p, op, s, am, self, drv] = await Promise.all([api("GET", "/profiles"), api("GET", "/operator"), api("GET", "/status"), api("GET", "/amateur"), api("GET", "/persons/me/identity"), api("GET", "/drivers")]);
    if (ctx.stale()) return;
    // Everyone sees the settings; only an admin can change them.
    const ro = !me.admin;
    const sel = el("select", { "aria-label": "Mode profile" }, p.profiles.map((x) => { const o = el("option", { value: x.id }, x.title); if (x.id === p.active) o.selected = true; return o; }));
    const decl = el("input", { type: "checkbox" });
    // Buttons apply at once, which would drop staged edits: ask first.
    const actNow = async (method, path, body) => {
      if (isDirty() && !confirm("The other changes on this page are not applied yet and will be lost. Go on?")) return;
      try { await api(method, path, body); } catch { return; }
      show("policy", true); refreshSaved();
    };
    const amateurAct = (method, body) => actNow(method, "/amateur", body);
    // Attended or unattended operation: the operator's choice, changed only here.
    const opButton = (label, attended) => {
      const b = el("button", { class: "act", type: "button", "aria-pressed": String(s.attended === attended),
        on: { click: () => { if (s.attended !== attended) actNow("PUT", "/operator", { attended }); } } }, label);
      b.disabled = ro;
      return b;
    };
    const unattended = []; // { link, sel, was }
    const unattendedPick = (link, mode, label) => {
      const x = el("select", { "aria-label": label }, [["off", "Off: does not transmit"], ["respond-only", "Answer only: answers stations that call"], ["full", "Fully on: as when attended"]]
        .map(([k, t]) => { const o = el("option", { value: k }, t); if (k === mode) o.selected = true; return o; }));
      x.disabled = ro;
      const u = { link, sel: x, was: mode };
      x.addEventListener("change", () => { x.classList.toggle("changed", x.value !== u.was); updateBar(); });
      unattended.push(u);
      return x;
    };
    const operation = el("fieldset", {}, el("legend", {}, "Operation"),
      el("div", { class: "choice", role: "group", "aria-label": "Operation" },
        opButton("Attended Operation", true), opButton("Unattended Operation", false)),
      el("p", { class: "muted" }, "In unattended operation, each amateur link does what you choose here, in the ranges marked for it on the ",
        pageLink("frequencies", "Frequencies page"), ". Other links are not affected."),
      table(["Amateur link", "In unattended operation"], [
        ...op.links.map((l) => [l.link + (l.up ? "" : " (not up)"), unattendedPick(l.link, l.mode, "Unattended operation of " + l.link)]),
        [op.links.length ? "Any other amateur link" : "Every amateur link", unattendedPick(null, op.unattended, "Unattended operation of other amateur links")]]));
    // Messages of people without a licence: the operator's choice, applied to each message
    // by the label its sender's node gave it.
    const carry = el("select", { id: "third-party" }, [["emergency", "Only in an emergency"], ["always", "Always"], ["never", "Never"]]
      .map(([k, t]) => { const o = el("option", { value: k }, t); if (k === op.third_party) o.selected = true; return o; }));
    carry.disabled = ro;
    const carryAbout = el("p", { class: "about", role: "status" });
    const describeCarry = () => { carryAbout.textContent = {
      emergency: "Amateur links carry distress calls, casualty records and messages written at nodes in emergency mode. While this node is in emergency mode, they carry everyone's messages.",
      always: "Amateur links carry everyone's messages. Many countries allow this only in an emergency, and most limit it between countries.",
      never: "Amateur links carry only messages written by licensed amateurs. Everyone else's stay off them even in an emergency, distress calls included.",
    }[carry.value]; };
    describeCarry();
    carry.addEventListener("change", () => { carry.classList.toggle("changed", carry.value !== op.third_party); describeCarry(); updateBar(); });
    const others = el("fieldset", {}, el("legend", {}, "Messages for other people"),
      el("div", { class: "toolbar" }, el("label", { for: "third-party" }, "Carry messages for people without a licence"), carry),
      carryAbout,
      el("p", { class: "muted" }, "Applies to amateur links only. A message that can't use one waits for Wi-Fi, licence-free radio or the internet. The node where a message is written labels it; a message without a label counts as from someone without a licence."),
      self.callsign
        ? el("p", { class: "muted" }, "Your own messages count as an amateur's: your profile has the callsign " + self.callsign + ".")
        : el("p", {}, "Your profile has no callsign, so your own messages count as from someone without a licence. If you hold one, ", pageLink("me", "add your callsign"), "."));
    // The callsign is entered on My identity and nowhere else. The station sends the one of
    // its operator: the administrator who turned amateur mode on or took it over since.
    const useMine = () => [
      el("p", { class: "muted" }, "By using your callsign you declare: " + am.declaration),
      el("p", {}, el("button", { class: "act", on: { click: () => amateurAct("PUT", { declaration: true }) } }, "Use my callsign, " + self.callsign))];
    const stationCall = ro ? []
      : am.own && self.callsign === am.callsign ? [el("p", {}, "This is your callsign. ", pageLink("me", "Change it or the SSID on My identity"), ".")]
      : self.callsign ? [el("p", {}, (am.own ? "The callsign on your profile is now " : "Your own callsign is ") + self.callsign + ". ", pageLink("me", "Change it on My identity"), "."), ...useMine()]
      : [el("p", {}, "To use your own callsign here, ", pageLink("me", "enter it on My identity"), " first.")];
    const sentAs = packetRadios(drv).map((x, _, all) => [all.length > 1 ? x.name + " " : "", el("strong", {}, packetAddress(am, x.ssid))]);
    const station = el("p", {}, "On. The callsign on air is ", el("strong", {}, am.callsign), ". ",
      sentAs.length ? ["Packets are sent as ", sentAs.map((x, n) => [n ? ", " : "", x]), ". "] : "",
      "Declared " + new Date(am.declared_ms).toLocaleString() + ".");
    const amateur = am.enabled
      ? el("fieldset", {}, el("legend", {}, "Amateur mode"),
          station,
          ...stationCall,
          ro ? "" : el("button", { class: "act", on: { click: () => amateurAct("DELETE") } }, "Turn amateur mode off"))
      : el("fieldset", {}, el("legend", {}, "Amateur mode"),
          el("p", { class: "muted" }, "Off. Amateur radios can transmit only in amateur mode. Traffic on amateur links is never encrypted and carries the operator's callsign."),
          ...(ro ? [] : !self.callsign ? [el("p", {}, "To turn it on, first ", pageLink("me", "enter your callsign on My identity"), ".")]
            : [el("p", {}, "The callsign on air will be yours, ", el("strong", {}, self.callsign), ". ", pageLink("me", "Change it on My identity"), "."),
            el("p", {}, el("label", {}, decl, " " + am.declaration)),
            el("button", { class: "act", on: { click: () => {
              if (!decl.checked) { showErr("Tick the declaration to turn amateur mode on."); return; }
              amateurAct("PUT", { declaration: true });
            } } }, "Turn amateur mode on")]));
    // Declaring an emergency keeps amateur mode: the node moves to the emergency
    // counterpart of its profile (licensed -> licensed-emergency).
    const inEmergency = s.mesh_mode === "emergency";
    const meshMode = el("fieldset", {}, el("legend", {}, "Emergency"),
      el("p", { class: "muted" }, inEmergency
        ? "This node is in emergency mode. SOS and Responder traffic go first."
        : "Declaring an emergency puts SOS and Responder traffic first. Amateur links stay on if amateur mode is on."),
      ro ? "" : el("button", { class: "act", on: { click: async () => {
        if (!inEmergency && !confirm("Declare an emergency on this node?")) return;
        if (isDirty() && !confirm("The other changes on this page are not applied yet and will be lost. Go on?")) return;
        await api("PUT", "/mesh-mode", { mode: inEmergency ? "normal" : "emergency" });
        show("policy", true); refreshSaved();
      } } }, inEmergency ? "End emergency" : "Declare emergency"));
    // Staged settings: the profile and the unattended choices. Amateur mode, emergency and
    // operation have their own buttons.
    sel.disabled = ro;
    const about = el("p", { class: "about", role: "status" });
    const describe = () => { about.textContent = p.profiles.find((x) => x.id === sel.value)?.description || ""; };
    describe();
    sel.addEventListener("change", () => { sel.classList.toggle("changed", sel.value !== p.active); describe(); updateBar(); });
    const changed = () => unattended.filter((u) => u.sel.value !== u.was);
    setPending({
      dirty: () => sel.value !== p.active || carry.value !== op.third_party || changed().length > 0,
      plan: () => [
        ...changed().map((u) => ({ method: "PUT", path: "/operator/unattended", body: { link: u.link, mode: u.sel.value } })),
        ...(carry.value !== op.third_party ? [{ method: "PUT", path: "/operator/third-party", body: { carry: carry.value } }] : []),
        ...(sel.value !== p.active ? [{ method: "PUT", path: "/profile", body: { id: sel.value } }] : []),
      ],
    });
    v.replaceChildren(
      ro ? el("p", { class: "muted" }, "Only an administrator of this node can change these settings.") : "",
      el("fieldset", {}, el("legend", {}, "Mode profile"), el("div", { class: "toolbar" }, sel, about)),
      meshMode,
      amateur,
      others,
      operation);
  },
  // Each mode profile's frequency table: rows of the Aegis frequency plan, which can only
  // be switched on or off, and the operator's own. Edits to several profiles can be
  // staged together.
  async frequencies(v, ctx) {
    const [f, drv] = await Promise.all([api("GET", "/frequencies"), api("GET", "/drivers")]);
    if (ctx.stale()) return;
    const ro = !me.admin;
    const CARRIER = { amateur: "Amateur", "licence-free": "Licence-free" };
    const BASIS = { conducted: "conducted", erp: "ERP", eirp: "EIRP" };
    const mhz = (hz) => (hz == null ? "" : String(hz / 1e6));
    const khz = (hz) => (hz == null ? "" : String(hz / 1e3));
    const watts = (mw) => (mw == null ? "" : String(mw / 1000));
    // The staged copy of each profile's table; user rows hold the text as typed.
    const draft = new Map(f.profiles.map((p) => [p.id, { ...p,
      aegis: p.rows.filter((r) => r.source === "aegis").map((r) => ({ ...r, choice: r.choice ?? null, was: r.choice ?? null,
        channels: r.channels.map((c) => ({ ...c, was: c.enabled })) })),
      user: p.rows.filter((r) => r.source === "user").map((r) => ({ name: r.name, carrier: r.carrier, low: mhz(r.low_hz), high: mhz(r.high_hz),
        enabled: r.enabled, unattended: r.unattended, power: watts(r.power_mw), unattendedPower: watts(r.unattended_power_mw), basis: r.power_basis || "conducted",
        channels: r.channels.map((c) => ({ name: c.name, center: mhz(c.center_hz), dial: mhz(c.dial_hz), mode: c.radio_mode || "", modulation: c.modulation, width: khz(c.bandwidth_hz),
          speed: c.bitrate_bps == null ? "" : String(c.bitrate_bps), coding: c.coding || "", calling: c.role === "calling", enabled: c.enabled })) })) }]));
    // `open` (the row shows its channels) is not part of the table.
    const rowKey = (x) => JSON.stringify(x, (k, y) => (k === "open" ? undefined : y));
    const userKey = (p) => rowKey(p.user);
    const loaded = new Map([...draft].map(([id, p]) => [id, userKey(p)]));
    // The region decides which plan rows start on; a row the operator switched stays so.
    let region = f.region || "", regionWas = region;
    const here = (r) => !r.regions || r.regions.includes(region);
    const starts = (r) => r.plan_enabled && here(r) && !r.off_in?.includes(region);
    const unattendedHere = (r) => (r.plan_unattended || !!r.unattended_in?.includes(region)) && !r.attended_in?.includes(region);
    // A row of another region, which the operator has not switched: listed only on request.
    const elsewhere = (r) => !here(r) && r.choice === null && r.was === null;
    let showAll = false;
    const isOn = (r) => r.choice ?? starts(r);
    const isChanged = (p) => p.aegis.some((r) => r.choice !== r.was || r.channels.some((c) => c.enabled !== c.was)) || userKey(p) !== loaded.get(p.id);
    if (!draft.has(freqProfile)) freqProfile = f.active;
    const shown = () => draft.get(freqProfile);

    const bad = (p, r, what) => { const e = new Error(p.title + ", '" + (r.name.trim() || "unnamed range") + "': " + what); e.keep = true; return e; };
    const body = (p) => {
      const hz = (r, t, what) => { const n = Math.round(Number(t) * 1e6); if (!t || !(n > 0)) throw bad(p, r, "enter the " + what + " frequency in MHz."); return n; };
      const mw = (r, t) => { if (t === "") return null; const n = Math.round(Number(t) * 1000); if (!(n > 0)) throw bad(p, r, "a power limit is at least 0.001 W; leave it empty if there is none."); return n; };
      const channel = (r, c) => {
        const at = (what) => bad(p, r, "channel '" + (c.name.trim() || "unnamed") + "': " + what);
        const n = (t, x, what) => { const y = Math.round(Number(t) * x); if (!t || !(y > 0)) throw at("enter the " + what + "."); return y; };
        if (!c.name.trim()) throw at("give it a name.");
        if (!c.modulation.trim()) throw at("enter the modulation.");
        return { name: c.name, center_hz: n(c.center, 1e6, "center frequency in MHz"), dial_hz: c.dial === "" ? null : n(c.dial, 1e6, "dial frequency in MHz"),
          radio_mode: c.mode, modulation: c.modulation, bandwidth_hz: n(c.width, 1e3, "width in kHz"), bitrate_bps: c.speed === "" ? null : n(c.speed, 1, "speed in bit/s"),
          coding: c.coding, role: c.calling ? "calling" : "alternate", enabled: c.enabled };
      };
      return {
        aegis_channels: Object.fromEntries(p.aegis.flatMap((r) => r.channels).filter((c) => c.enabled !== c.plan_enabled).map((c) => [c.id, c.enabled])),
        aegis: Object.fromEntries(p.aegis.filter((r) => r.choice !== null).map((r) => [r.id, r.choice])),
        user: p.user.map((r) => {
          if (!r.name.trim()) throw bad(p, r, "give it a name.");
          const low_hz = hz(r, r.low, "lowest"), high_hz = hz(r, r.high, "highest");
          if (low_hz >= high_hz) throw bad(p, r, "the lowest frequency must be below the highest.");
          const ham = r.carrier === "amateur";
          return { name: r.name, carrier: r.carrier, low_hz, high_hz, enabled: r.enabled, unattended: ham && r.unattended,
            power_mw: mw(r, r.power), unattended_power_mw: ham && r.unattended ? mw(r, r.unattendedPower) : null, power_basis: r.basis,
            channels: r.channels.map((c) => channel(r, c)) };
        }),
      };
    };

    const none = () => el("span", { class: "muted" }, "not set");
    const box = (r, key, label, after) => {
      const c = el("input", { type: "checkbox", "aria-label": label });
      c.checked = r[key]; c.disabled = ro;
      c.addEventListener("change", () => { r[key] = c.checked; updateBar(); if (after) after(); });
      return c;
    };
    const field = (r, key, label, attrs) => {
      const i = el("input", { "aria-label": label, ...attrs });
      i.value = r[key]; i.disabled = ro;
      i.addEventListener("input", () => { r[key] = i.value; updateBar(); });
      return i;
    };
    const pick = (r, key, label, choices, after) => {
      const x = el("select", { "aria-label": label }, choices.map(([k, t]) => { const o = el("option", { value: k }, t); if (k === r[key]) o.selected = true; return o; }));
      x.disabled = ro;
      x.addEventListener("change", () => { r[key] = x.value; updateBar(); if (after) after(); });
      return x;
    };
    const num = { type: "number", step: "any", min: "0" };
    const cell = (c) => el("td", {}, c);
    // A row of the table, and under it its channels when they are open.
    const row = (p, r, on, cells) => {
      const n = r.name || "new range", live = r.channels.filter((c) => c.enabled).length;
      const b = el("button", { class: "act", type: "button", "aria-expanded": String(!!r.open), "aria-label": "Channels of " + n, on: { click: () => { r.open = !r.open; draw(); } } },
        (r.channels.length === 0 ? "none yet" : live === r.channels.length ? String(live) : live + " of " + r.channels.length) + (r.open ? " \u25b4" : " \u25be"));
      cells.splice(3, 0, cell(b));
      return [el("tr", { class: on ? "" : "off" }, cells), r.open ? el("tr", {}, el("td", { colspan: String(cells.length), class: "channels" }, channels(p, r, n))) : ""];
    };
    const toCheck = (c) => (c.unconfirmed && (!region || !c.unconfirmed_in || c.unconfirmed_in.includes(region)) ? el("span", { class: "warn" }, " to be confirmed: " + c.unconfirmed) : "");
    const channels = (p, r, n) => {
      const mine = r.source !== "aegis";
      const add = () => {
        r.channels.push({ name: "", center: "", dial: "", mode: "", modulation: "", width: "", speed: "", coding: "", calling: !r.channels.length, enabled: true });
        updateBar(); draw();
        const names = tbl.querySelectorAll('input[aria-label="Channel name, ' + CSS.escape(n) + '"]'); names[names.length - 1]?.focus();
      };
      const rows = r.channels.map((c) => {
        const cn = c.name || "new channel", l = (what) => what + " of " + cn + " in " + n;
        const use = box(c, "enabled", "Use channel " + cn + " in " + n, draw);
        if (!mine) {
          use.classList.toggle("changed", c.enabled !== c.was);
          return el("tr", { class: c.enabled ? "" : "off" }, [cell(use),
            cell([c.name, toCheck(c), c.note ? el("div", { class: "note muted" }, c.note) : null, !c.enabled && c.role === "calling" ? el("div", { class: "note warn" }, "This is a calling channel. Nodes listen here for others.") : null]),
            cell(mhz(c.center_hz)), cell(mhz(c.dial_hz ?? c.center_hz)), cell(c.radio_mode || "\u2013"), cell(c.modulation), cell(khz(c.bandwidth_hz)), cell(c.bitrate_bps == null ? "\u2013" : String(c.bitrate_bps)), cell(c.coding || "\u2013"), cell(c.role === "calling" ? "yes" : "no"), cell("")]);
        }
        return el("tr", { class: c.enabled ? "" : "off" }, [cell(use), cell(field(c, "name", "Channel name, " + n, { size: 14, maxlength: 40, placeholder: "name" })),
          cell(field(c, "center", l("Center frequency, MHz,"), num)), cell(field(c, "dial", l("Dial frequency, MHz,"), { ...num, placeholder: "same" })),
          cell(field(c, "mode", l("Radio mode"), { size: 8, maxlength: 60, placeholder: "FM" })), cell(field(c, "modulation", l("Modulation"), { size: 8, maxlength: 60, placeholder: "AFSK" })),
          cell(field(c, "width", l("Width, kHz,"), { ...num, class: "power" })), cell(field(c, "speed", l("Speed, bit/s,"), { ...num, class: "power" })), cell(field(c, "coding", l("Coding"), { size: 12, maxlength: 60, placeholder: "AX.25" })),
          cell(box(c, "calling", "Calling channel: " + cn + " in " + n)),
          cell(ro ? "" : el("button", { class: "act", type: "button", on: { click: () => { r.channels.splice(r.channels.indexOf(c), 1); updateBar(); draw(); } } }, "Remove"))]);
      });
      return [rows.length ? el("table", {}, el("tr", {}, ["Use", "Channel", "Center (MHz)", "Dial (MHz)", "Radio mode", "Modulation", "Width (kHz)", "Speed (bit/s)", "Coding", "Calling", ""].map((h) => el("th", {}, h))), rows)
        : el("p", { class: "muted" }, mine ? "No channels yet." : "The Aegis channel plan has no channel here yet."),
        mine && !ro ? el("button", { class: "act", type: "button", on: { click: add } }, "Add a channel") : ""];
    };
    const aegisRow = (p, r) => {
      const ham = r.carrier === "amateur";
      const power = (mw) => (mw == null ? none() : watts(mw) + " W " + BASIS[r.power_basis || "conducted"]);
      const c = el("input", { type: "checkbox", "aria-label": "Use " + r.name });
      c.checked = isOn(r); c.disabled = ro;
      c.addEventListener("change", () => { r.choice = c.checked; updateBar(); draw(); });
      c.classList.toggle("changed", r.choice !== r.was);
      const reset = () => { r.choice = null; updateBar(); draw(); };
      return row(p, r, isOn(r), [cell(c), cell("Aegis"), cell([r.name, r.note ? el("div", { class: "note muted" }, r.note) : null]), cell(CARRIER[r.carrier]), cell(mhz(r.low_hz) + "\u2013" + mhz(r.high_hz)), cell(ham ? (unattendedHere(r) ? "yes" : "no") : "\u2013"),
        cell(power(r.power_mw)), cell(ham && unattendedHere(r) ? (r.unattended_power_mw == null ? none() : power(r.unattended_power_mw)) : "\u2013"),
        cell(r.choice === null ? "" : ro ? el("span", { class: "muted" }, "set by the operator")
          : el("button", { class: "act", type: "button", title: "You switched this row yourself, so the region does not change it. Reset follows the plan and region again.", "aria-label": "Reset " + r.name, on: { click: reset } }, "Reset"))]);
    };
    const userRow = (p, r) => {
      const n = r.name || "new range", ham = r.carrier === "amateur";
      return row(p, r, r.enabled, [cell(box(r, "enabled", "Use " + n, draw)), cell("User"), cell(field(r, "name", "Name", { size: 13, maxlength: 40, placeholder: "name" })),
        cell(pick(r, "carrier", "Carrier of " + n, p.carriers.map((c) => [c, CARRIER[c]]), draw)),
        cell([field(r, "low", "Lowest frequency of " + n + ", MHz", num), " \u2013 ", field(r, "high", "Highest frequency of " + n + ", MHz", num)]),
        cell(ham ? box(r, "unattended", "Use " + n + " in unattended operation", draw) : "\u2013"),
        cell([field(r, "power", "Power limit of " + n + ", W", { ...num, class: "power" }), " W ", pick(r, "basis", "Power basis of " + n, Object.entries(BASIS))]),
        cell(ham && r.unattended ? [field(r, "unattendedPower", "Unattended power limit of " + n + ", W", { ...num, class: "power" }), " W"] : "\u2013"),
        cell(ro ? "" : el("button", { class: "act", type: "button", on: { click: () => { p.user.splice(p.user.indexOf(r), 1); updateBar(); draw(); } } }, "Remove"))]);
    };
    const profile = el("select", { "aria-label": "Mode profile" }, f.profiles.map((p) => {
      const o = el("option", { value: p.id }, p.title); if (p.id === freqProfile) o.selected = true; return o; }));
    profile.addEventListener("change", () => { freqProfile = profile.value; draw(); });
    const about = el("p", { class: "about", role: "status" });
    const regionSel = el("select", { "aria-label": "Region" }, [{ id: "", title: "Not set" }, ...f.regions].map((x) => {
      const o = el("option", { value: x.id }, x.title); if (x.id === region) o.selected = true; return o; }));
    regionSel.disabled = ro;
    regionSel.addEventListener("change", () => { region = regionSel.value; regionSel.classList.toggle("changed", region !== regionWas); updateBar(); draw(); });
    const regionNote = el("p", { role: "status" });
    const from = el("select", { "aria-label": "Profile to copy from" });
    const copy = () => {
      const p = shown(), src = draft.get(from.value);
      if (!src) return;
      const have = new Set(p.user.map(rowKey));
      const fits = src.user.filter((r) => p.carriers.includes(r.carrier));
      const fresh = fits.filter((r) => !have.has(rowKey(r)));
      p.user.push(...fresh.map((r) => structuredClone(r)));
      const why = [];
      if (fits.length > fresh.length) why.push((fits.length - fresh.length) + " already here");
      if (src.user.length > fits.length) why.push((src.user.length - fits.length) + " for links this profile does not use");
      showOk((fresh.length ? "Copied " + fresh.length + " user range" + (fresh.length === 1 ? "" : "s") : "Nothing to copy: " + src.title + " has " + (src.user.length ? "no new user ranges" : "no user ranges"))
        + (why.length ? " (" + why.join(", ") + ")" : ""));
      updateBar(); draw();
    };
    const add = () => {
      const p = shown();
      p.user.push({ name: "", carrier: p.carriers.includes("amateur") ? "amateur" : p.carriers[0], low: "", high: "", enabled: true, unattended: false, power: "", unattendedPower: "", basis: "conducted", channels: [], open: true });
      updateBar(); draw();
      const names = tbl.querySelectorAll("input[aria-label=Name]"); names[names.length - 1].focus();
    };
    const tbl = el("div"), linkTable = el("div");
    const all = el("input", { type: "checkbox" });
    all.addEventListener("change", () => { showAll = all.checked; draw(); });
    const draw = () => {
      const p = shown();
      const kept = from.value;
      about.textContent = (p.id === f.active ? "In use now. " : "Not in use now. ") + p.description;
      regionNote.className = region ? "muted" : "warn";
      regionNote.textContent = region
        ? "The region decides which Aegis rows start switched on, and which of them unattended operation may use, in every mode profile. Your own ranges and the rows you switched yourself stay as they are. Regional laws and regulations change. As a radio operator, whether operating licensed or on unlicensed frequencies, you are solely responsible for operating your radio stations within the law and with respect for other radio users. The band and channel plans below may be useful as a starting point, but it is up to you to verify that you are operating legally."
        : "Choose the region this node operates in. Until then, 2.4 GHz is the only licence-free Aegis row that starts switched on.";
      from.replaceChildren(...f.profiles.filter((x) => x.id !== p.id).map((x) => { const o = el("option", { value: x.id }, x.title); if (x.id === kept) o.selected = true; return o; }));
      // A redraw replaces the control that caused it: put the focus back on its successor.
      const label = tbl.contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : null;
      tbl.replaceChildren(el("table", { class: "freq" },
        el("tr", {}, ["Use", "Source", "Band", "Channels", "Type", "Limits (MHz)", "Unattended", "Power limit", "Unattended power limit", ""].map((h) => el("th", {}, h))),
        p.aegis.filter((r) => showAll || !elsewhere(r)).map((r) => aegisRow(p, r)), p.user.map((r) => userRow(p, r))));
      if (label) [...tbl.querySelectorAll("[aria-label]")].find((x) => x.getAttribute("aria-label") === label)?.focus();
      drawRadios();
    };
    // ---- attached radios: what each is, and the channel it is on ----
    const TYPES = new Map(f.radio_types.map((t) => [t.id, t]));
    const RIGS = { rigctld: ["Hamlib rigctld", "127.0.0.1:4532"], flrig: ["FLRig", "127.0.0.1:12345"] };
    const radioKey = (x) => JSON.stringify([x.type, x.chan, x.kind, x.address, x.mode]);
    const radioChanged = (x) => radioKey(x) !== x.was;
    const chanKey = (c) => JSON.stringify([c.center, c.dial, c.modulation, c.width, c.speed, c.coding]);
    const offset = (c) => [Math.floor(c.center - c.width / 2 - c.dial), Math.ceil(c.center + c.width / 2 - c.dial)];
    const controlled = (x) => (x.type ? TYPES.get(x.type).control : !!x.config.rig);
    // The channels a radio could use: those switched on in the profile in use, in the
    // ranges switched on, of its kind of link and radio.
    const offered = (x) => {
      const p = draft.get(f.active), t = TYPES.get(x.type), out = [];
      if (!p) return out;
      const put = (band, c) => {
        if (!(c.center > 0 && c.dial > 0 && c.width > 0) || !c.modulation) return;
        if (t && (c.center < t.covers.low_hz || c.center > t.covers.high_hz || t.modem === !!c.mode)) return;
        out.push({ ...c, band, key: chanKey(c) });
      };
      for (const r of p.aegis) if (r.carrier === x.carrier && isOn(r)) for (const c of r.channels) if (c.enabled)
        put(r.name, { name: c.name, center: c.center_hz, dial: c.dial_hz ?? c.center_hz, mode: c.radio_mode || "", modulation: c.modulation, width: c.bandwidth_hz, speed: c.bitrate_bps ?? null, coding: c.coding || "", calling: c.role === "calling", unconfirmed: c.unconfirmed, unconfirmed_in: c.unconfirmed_in, note: c.note });
      for (const r of p.user) if (r.carrier === x.carrier && r.enabled) for (const c of r.channels) if (c.enabled) {
        const center = Math.round(Number(c.center) * 1e6);
        put(r.name, { name: c.name, center, dial: c.dial === "" ? center : Math.round(Number(c.dial) * 1e6), mode: c.mode.trim(), modulation: c.modulation.trim(), width: Math.round(Number(c.width) * 1e3), speed: c.speed === "" ? null : Math.round(Number(c.speed)), coding: c.coding.trim(), calling: c.calling });
      }
      return out;
    };
    // The channel a radio's settings match. A setting it does not have is not compared.
    const matching = (x) => {
      const cfg = x.config, sig = cfg.rig ? cfg.rig.signal_hz : cfg.signal_hz, speed = cfg.bitrate_bps ?? (x.carrier === "amateur" ? 1200 : null);
      return offered(x).find((c) => c.dial === cfg.frequency_hz && (!sig || (!sig[0] && !sig[1]) || String(sig) === String(offset(c)))
        && (speed == null || c.speed == null || c.speed === speed));
    };
    // The control program's name for a mode. FLRig uses the radio's own names.
    const rigMode = (c, kind) => (!c || !c.mode ? "" : /^FM narrow/i.test(c.mode) ? (kind === "rigctld" ? "FMN" : "") : /^FM/i.test(c.mode) ? "FM" : kind === "rigctld" && /^USB data/i.test(c.mode) ? "PKTUSB" : /data/i.test(c.mode) ? "" : c.mode.toUpperCase());
    const radios = drv.instances.filter((i) => i.kind === "kiss").map((i) => {
      const rig = i.config.rig;
      const x = { name: i.name, enabled: i.enabled, on: i.on, config: i.config, carrier: i.config.profile === "amateur-tnc" ? "amateur" : "licence-free", type: i.config.radio_type || "",
        kind: rig?.kind || "rigctld", address: rig?.address || RIGS.rigctld[1], mode: rig?.set_mode || rig?.modes?.[0] || "" };
      if (!TYPES.has(x.type)) x.type = "";
      x.chan = matching(x)?.key ?? null;
      x.was = radioKey(x);
      return x;
    });
    // The driver's settings with this radio type and channel. The rest stays as it was.
    const radioBody = (x) => {
      const fail = (what) => { const e = new Error("Radio '" + x.name + "': " + what); e.keep = true; return e; };
      const cfg = structuredClone(x.config), c = offered(x).find((o) => o.key === x.chan);
      if (x.chan && !c) throw fail("its channel is no longer switched on. Choose another.");
      if (x.type) cfg.radio_type = x.type; else delete cfg.radio_type;
      const rigSignal = cfg.rig?.signal_hz;
      if (controlled(x)) {
        if (!x.address.trim()) throw fail("enter the address of the rig control program.");
        cfg.rig = { ...cfg.rig, kind: x.kind, address: x.address.trim() };
        if (cfg.signal_hz) { cfg.rig.signal_hz = cfg.signal_hz; delete cfg.signal_hz; }
      } else {
        delete cfg.rig;
        if (rigSignal) cfg.signal_hz = rigSignal;
      }
      if (c) {
        if (cfg.rig && cfg.frequency_hz !== c.dial) delete cfg.rig.slots_hz;
        cfg.frequency_hz = c.dial;
        if (c.speed == null) delete cfg.bitrate_bps; else cfg.bitrate_bps = c.speed;
        (cfg.rig || cfg).signal_hz = offset(c);
      }
      if (cfg.rig) {
        const m = x.mode.trim();
        if (c) cfg.rig.tune = true;
        if (m) { cfg.rig.set_mode = m; if (!cfg.rig.modes?.some((y) => y.toLowerCase() === m.toLowerCase())) cfg.rig.modes = [m]; }
        else { delete cfg.rig.set_mode; delete cfg.rig.modes; }
        if (cfg.frequency_hz == null) throw fail("choose the channel the node should tune it to.");
      }
      return { name: x.name, kind: "kiss", enabled: x.enabled, config: cfg };
    };
    const radioBoxes = el("div");
    const drawRadios = () => {
      const label = radioBoxes.contains(document.activeElement) ? document.activeElement.getAttribute("aria-label") : null;
      radioBoxes.replaceChildren(...radios.map((x) => {
        const list = offered(x), auto = controlled(x), t = TYPES.get(x.type), modem = t ? t.modem : x.carrier === "licence-free";
        const choose = (c) => { x.chan = c.key; x.mode = rigMode(c, x.kind); };
        const type = el("select", { "aria-label": "Radio type of " + x.name }, [{ id: "", title: "Not set" }, ...f.radio_types].map((o) => {
          const y = el("option", { value: o.id }, o.title); if (o.id === x.type) y.selected = true; return y; }));
        type.disabled = ro;
        type.addEventListener("change", () => {
          x.type = type.value;
          const now = offered(x), kept = now.find((c) => c.key === x.chan) || matching(x);
          x.chan = kept?.key ?? null;
          // A radio without a frequency starts on the calling channel, if there is just one.
          const calling = now.filter((c) => c.calling);
          const first = kept || (x.config.frequency_hz == null && calling.length === 1 ? calling[0] : null);
          if (first && (!kept || !x.mode)) choose(first);
          updateBar(); drawRadios();
        });
        const text = (key, what, attrs) => { const i = el("input", { "aria-label": what + " of " + x.name, ...attrs }); i.value = x[key]; i.disabled = ro; i.addEventListener("input", () => { x[key] = i.value; updateBar(); }); return i; };
        const kind = el("select", { "aria-label": "Rig control of " + x.name }, Object.entries(RIGS).map(([k, [n]]) => { const o = el("option", { value: k }, n); if (k === x.kind) o.selected = true; return o; }));
        kind.disabled = ro;
        kind.addEventListener("change", () => {
          if (x.address === RIGS[x.kind][1]) x.address = RIGS[kind.value][1];
          x.kind = kind.value;
          const c = list.find((o) => o.key === x.chan); if (c) x.mode = rigMode(c, x.kind);
          updateBar(); drawRadios();
        });
        const set = x.config.frequency_hz, on = list.find((c) => c.key === x.chan);
        const head = modem ? "Set your modem to " : auto ? "The node tunes this radio to " : "Tune your radio to ";
        const many = list.length > 1;
        return el("fieldset", {}, el("legend", {}, x.name + (x.on ? "" : " (disabled)")),
          el("div", { class: "toolbar" }, el("label", {}, "Radio type ", type),
            auto ? [el("label", {}, "Rig control ", kind), el("label", {}, "Address ", text("address", "Rig control address", { size: 18 })),
              el("label", {}, "Mode name ", text("mode", "Mode name", { size: 9, placeholder: "not checked" }))] : ""),
          auto ? el("p", { class: "muted" }, "The mode name is what the rig control program calls the mode. The node sets it, and checks it before it transmits. Left empty, the mode is yours to set.") : "",
          x.config.rig && !auto ? el("p", { class: "warn" }, "Applying this removes the rig control settings of this radio.") : "",
          list.length ? el("div", { class: "tune" },
            el("p", {}, el("strong", {}, head + (many ? "one of these channels" : "this channel") + (auto ? "." : many ? ", then tick the one you chose." : ", then tick it."))),
            table(["", modem ? "Frequency (MHz)" : "Dial (MHz)", modem ? "" : "Radio mode", "Modem", "Channel"], list.map((c) => {
              const b = el("input", { type: "radio", name: "channel-" + x.name, "aria-label": "Channel of " + x.name + ": " + c.band + ", " + c.name });
              b.checked = c.key === x.chan; b.disabled = ro;
              b.addEventListener("change", () => { choose(c); updateBar(); drawRadios(); });
              return [b, el("strong", {}, mhz(c.dial)), c.mode || (modem ? "" : "\u2013"), [c.modulation, c.speed == null ? "" : c.speed + " bit/s", c.coding, khz(c.width) + " kHz wide"].filter(Boolean).join(", "),
                [c.band + ": " + c.name, c.calling ? el("span", { class: "muted" }, " calling channel") : "", toCheck(c), c.note ? el("div", { class: "note muted" }, c.note) : ""]];
            })),
            auto && x.config.tnc?.type !== "direwolf" ? el("p", { class: "muted" }, "The node cannot set the modem. Set it as shown.") : "")
            : el("p", { class: "warn" }, "No channel for this radio is switched on in the mode profile in use, " + (draft.get(f.active)?.title || f.active) + ". Switch on a band that has channels below, or add a range and channels of your own."),
          set != null && !on ? el("p", { class: "warn" }, "It is set to " + mhz(set) + " MHz, which is not one of these channels. Nodes that follow the channel plan will not hear it there.") : "");
      }));
      if (label) [...radioBoxes.querySelectorAll("[aria-label]")].find((e) => e.getAttribute("aria-label") === label)?.focus();
    };
    const own = (r) => r.own.allowed.length || r.own.allowed_unattended.length;
    v.replaceChildren(
      ro ? el("p", { class: "muted" }, "Only an administrator of this node can change these settings.") : "",
      el("div", { class: "toolbar" }, el("label", {}, "Region ", regionSel)), regionNote,
      el("h3", {}, "Your radios"),
      radioBoxes,
      radios.length ? el("p", { class: "muted" }, "These channels come from the mode profile in use. Applying a change here restarts the radio's link.") : el("p", { class: "muted" }, "No radio is set up. Add one on the ", pageLink("drivers", "Drivers page"), "."),
      linkTable,
      el("h3", {}, "Bands and channels"),
      el("p", {}, "Stations hear each other only when all settings of their channel match. Attached radios transmit only when the whole signal is inside the limits of a band that is switched on. In unattended operation, amateur links keep to the bands marked Unattended."),
      el("p", { class: "muted" }, "Aegis bands and channels (channel plan version " + f.channel_plan + ") are the same on every node, so they can only be switched on or off. Switching a channel off stops offering it above. For anything else, add a range with channels of your own. Each mode profile has its own table."),
      el("p", { class: "muted" }, "Power limits are for your reference: the node cannot read or set a radio's power. Set it on the radio."),
      el("div", { class: "toolbar" }, el("label", {}, "Mode profile ", profile), about),
      el("div", { class: "toolbar" },
        ro ? "" : el("span", {}, el("button", { class: "act", type: "button", on: { click: copy } }, "Copy from"), " ", from, el("span", { class: "muted" }, " user ranges only")),
        ro ? "" : el("button", { class: "act", type: "button", on: { click: add } }, "Add a range"),
        el("label", {}, all, " Show the bands of other regions")),
      tbl);
    setPending({
      dirty: () => region !== regionWas || [...draft.values()].some(isChanged) || radios.some(radioChanged),
      plan: () => [
        ...(region !== regionWas ? [{ method: "PUT", path: "/region", body: { region: region || null }, done: () => { regionWas = region; } }] : []),
        ...[...draft.values()].filter(isChanged).map((p) => ({ method: "PUT", path: "/frequencies/" + encodeURIComponent(p.id), body: body(p), keep: true, done: () => {
          for (const r of p.aegis) { r.was = r.choice; for (const c of r.channels) c.was = c.enabled; }
          loaded.set(p.id, userKey(p));
        } })),
        ...radios.filter(radioChanged).map((x) => ({ method: "PUT", path: "/drivers/" + encodeURIComponent(x.name), body: radioBody(x), done: () => { x.was = radioKey(x); } })),
      ],
    });
    draw();
    const drawLinks = (links) => linkTable.replaceChildren(links.length ? table(["Link", "Type", "Frequency", "Limits from", "May transmit now"], links.map((r) => [r.link, CARRIER[r.carrier],
        r.frequency_hz ? mhz(r.frequency_hz) + " MHz" : el("span", { class: "warn" }, "not configured, so not checked"),
        own(r) ? ["its own driver settings ", el("span", { class: "muted" }, "(allowed, allowed_unattended), not this page")] : "this page",
        r.may_transmit ? el("span", { class: "ok" }, "yes") : [el("span", { class: "bad" }, "no"), ": " + r.reasons.join("; ")]]))
        : el("p", { class: "muted" }, "No attached radio is up."));
    drawLinks(f.radios);
    every(ctx, 3000, () => api("GET", "/frequencies").then((x) => drawLinks(x.radios)));
  },
  async messages(v, ctx) {
    if (!formDefs) formDefs = await api("GET", "/forms").catch(() => []);
    if (ctx.stale()) return;
    // The node refuses classes that need a responder credential from anyone without one,
    // so they are offered only to responders.
    const cls = el("select", { "aria-label": "Message class" }, CLASSES.map(([k, t]) => {
      const o = el("option", { value: k }, t + (NEEDS_CREDENTIAL.has(k) ? " (responders)" : ""));
      o.disabled = NEEDS_CREDENTIAL.has(k) && !me.responder;
      return o;
    }));
    const KINDS = { person: ["a person", "name-123456@user.aegis.mesh, listed in the directory"], node: ["a node", "node id (32 hex digits)"], channel: ["a channel", "channel name"], area: ["an area", "H3 cell, from the gateway map"],
      role: ["a role", "role name"], neighbourhood: ["nearby nodes", "hops (1 to 255, default 1)"] };
    const kind = el("select", { "aria-label": "Send to" }, Object.entries(KINDS).map(([k, [t]]) => el("option", { value: k }, t)));
    const to = el("input", { size: 36, "aria-label": "Address", autocomplete: "off" });
    const hint = () => { to.placeholder = KINDS[kind.value][1]; };
    kind.addEventListener("change", hint);
    const body = el("textarea", { placeholder: "Message", "aria-label": "Message text" });
    if (composeTo) { kind.value = composeTo.kind; to.value = composeTo.to; composeTo = null; }
    hint();
    const destination = () => {
      const k = kind.value, t = to.value.trim();
      return k === "person" ? { kind: k, address: t } : k === "node" ? { kind: k, id: t } : k === "channel" ? { kind: k, name: t } : k === "area" ? { kind: k, cell: t }
        : k === "role" ? { kind: k, role: t } : { kind: k, hops: t ? Number(t) : 1 };
    };
    // Why the address cannot be sent to, or null. The node checks again and refuses
    // anything it cannot route.
    const addressProblem = () => {
      const k = kind.value, t = to.value.trim();
      if (k === "neighbourhood") return /^\d+$/.test(t || "1") && Number(t || "1") >= 1 && Number(t || "1") <= 255 ? null : "Hops must be a whole number from 1 to 255.";
      if (!t) return { person: "Enter the person's address. The directory finds it by name.", node: "Enter the node id to send to.", channel: "Enter a channel name.", area: "Enter an H3 cell index.", role: "Enter a role." }[k];
      if (k === "person" && !/^[^@\s]+-\d{6}@user\.aegis\.mesh$/i.test(t)) return "A person's address looks like name-123456@user.aegis.mesh.";
      if (k === "node" && !/^[0-9a-fA-F]{32}$/.test(t)) return "A node id is 32 hex digits.";
      if (k === "area" && !/^[0-9a-fA-F]{1,16}$/.test(t)) return "An area is an H3 cell index in hex.";
      return null;
    };
    const checkAddress = () => { const p = addressProblem(); if (p) { showErr(p); to.focus(); } return !p; };
    // After a send the page keeps the address, so a reply or a second message goes to the
    // same place; only the lists are redrawn.
    const busy = async (btn, f) => { btn.disabled = true; try { await f(); } catch { /* shown by api() */ } finally { btn.disabled = false; } };
    const sendBtn = el("button", { class: "act" }, "Send");
    sendBtn.addEventListener("click", () => busy(sendBtn, async () => {
      if (!checkAddress()) return;
      if (!body.value.trim()) { showErr("Type a message."); body.focus(); return; }
      await api("POST", "/messages", { class: cls.value, destination: destination(), body: body.value });
      body.value = ""; showOk("Sent"); drawLists().catch(() => {});
    }));
    // Typed forms (ICS-213, resource request, welfare): fields from the node's public tables.
    // Each form has its own class; one that needs a responder credential is offered only to responders.
    const usable = (f) => me.responder || !NEEDS_CREDENTIAL.has(f.class);
    const pickForm = el("select", { "aria-label": "Form" }, formDefs.map((f) => {
      const o = el("option", { value: f.kind }, f.title + (NEEDS_CREDENTIAL.has(f.class) ? " (responders)" : ""));
      o.disabled = !usable(f);
      return o;
    }));
    const firstUsable = formDefs.find(usable);
    if (firstUsable) pickForm.value = firstUsable.kind;
    const grid = el("div", { class: "formgrid" });
    let inputs = {};
    const localNow = () => { const d = new Date(); d.setSeconds(0, 0); return new Date(d - d.getTimezoneOffset() * 60000).toISOString().slice(0, 16); };
    const formDef = () => formDefs.find((x) => x.kind === pickForm.value);
    const drawForm = () => {
      const f = formDef();
      if (!f) { grid.replaceChildren(); return; }
      inputs = {};
      grid.replaceChildren(...f.fields.flatMap((d) => {
        const id = "form-" + d.name;
        const input = d.type === "choice" ? el("select", { id }, el("option", { value: "" }, ""), d.choices.map((c) => el("option", { value: c }, c)))
          : d.type === "time" ? el("input", { id, type: "datetime-local" })
          : d.type === "count" ? el("input", { id, type: "number", min: "0" })
          : d.max > 200 ? el("textarea", { id, maxlength: String(d.max) })
          : el("input", { id, size: 40, maxlength: String(d.max) });
        if (d.type === "time" && d.name === "time") input.value = localNow();
        inputs[d.name] = [d, input];
        return [el("label", { for: id }, d.label + (d.required ? " *" : "")), input];
      }));
    };
    pickForm.addEventListener("change", drawForm);
    drawForm();
    const formBtn = el("button", { class: "act" }, "Send form");
    formBtn.addEventListener("click", () => busy(formBtn, async () => {
      const f = formDef();
      if (!f || !checkAddress()) return;
      const fields = {};
      for (const [name, [d, input]] of Object.entries(inputs)) {
        const x = input.value.trim();
        if (!x) { if (d.required) { showErr(d.label + " is required."); input.focus(); return; } continue; }
        fields[name] = d.type === "time" ? Math.floor(new Date(x).getTime() / 1000) : d.type === "count" ? Number(x) : x;
      }
      await api("POST", "/messages", { class: f.class, destination: destination(), body: "", form: { kind: f.kind, fields } });
      showOk("Form sent"); drawForm(); drawLists().catch(() => {});
    }));
    const text = (b) => el("div", { class: "pre" }, b);
    const when = (m) => new Date(m.created_ms).toLocaleString();
    const dest = (d) => d.kind === "person" ? d.address : d.kind === "node" ? nodeRef(d.id, "node ") : d.kind === "channel" ? "#" + d.name : d.kind === "role" ? "role " + d.role
      : d.kind === "area" ? "area " + d.cell : "nearby (" + d.hops + " hop" + (d.hops === 1 ? "" : "s") + ")";
    const who = (m) => [m.sender_name, (m.from_person || "").split("@")[0]].filter(Boolean).join(" · ");
    const from = (m) => who(m) ? [who(m), " ", el("span", { class: "muted" }, nodeRef(m.source_node, "at "))] : nodeRef(m.source_node);
    const pending = (m) => m.state.state === "queued" || m.state.state === "forwarded";
    const state = (m) => m.state.state + (m.state.state === "forwarded" ? " (" + m.state.links + ")" : m.state.reason ? ": " + m.state.reason : "");
    const cancel = (m) => pending(m) && m.message.class !== "sos"
      ? el("button", { class: "act", on: { click: async () => {
          if (!confirm("Withdraw this message? Copies already delivered stay delivered.")) return;
          try { await api("POST", "/messages/" + m.id + "/cancel"); } catch { return; }
          showOk("Cancelled; the cancel is spreading"); drawLists().catch(() => {});
        } } }, "Cancel") : "";
    const lists = el("div");
    const drawLists = async () => {
      const [inbox, sent] = await Promise.all([api("GET", "/messages?view=inbox&limit=100"), api("GET", "/messages?view=sent&limit=100"), loadNames()]);
      if (ctx.stale()) return;
      lists.replaceChildren(
        el("h3", {}, "Inbox"),
        inbox.length ? table(["When", "Class", "From", "To", "State", "Message"], inbox.reverse().map((m) => [when(m), m.message.class, from(m), dest(m.message.destination), m.state.state, text(m.message.body)]))
          : el("p", { class: "muted" }, "No messages yet. New ones appear here as they arrive."),
        el("h3", {}, "Sent"),
        sent.length ? table(["When", "Class", "To", "State", "Message", ""], sent.reverse().map((m) => [when(m), m.message.class, dest(m.message.destination), state(m), text(m.message.body), cancel(m)]))
          : el("p", { class: "muted" }, "Nothing sent from this sign-in yet."));
    };
    await drawLists();
    if (ctx.stale()) return;
    // New and changed messages arrive as node events; redraw the lists, not the composer.
    ctx.onMessage = () => drawLists().catch(() => {});
    const where = el("p", {}, "To ", kind, " ", to);
    const formBox = el("fieldset", {}, el("legend", {}, "Send a form"), pickForm, grid, formBtn);
    const textBox = el("fieldset", {}, el("legend", {}, "Send text"), el("p", {}, el("label", {}, "Class ", cls)), body, sendBtn);
    v.replaceChildren(
      where,
      ...(emergency ? [formBox, el("details", {}, el("summary", {}, "Free text"), textBox)] : [textBox, el("details", {}, el("summary", {}, "Forms (ICS-213, resource request, welfare)"), formBox)]),
      lists);
  },
  async router(v, ctx) {
    // The policy and forwarder, staged; below them the status, redrawn on a timer.
    const c = await api("GET", "/components");
    if (ctx.stale()) return;
    const pick = (which) => {
      const x = el("select", { "aria-label": which }, c.available[which].map((k) => { const o = el("option", { value: k }, k); if (k === c.active[which].kind) o.selected = true; return o; }));
      x.disabled = !me.admin;
      x.addEventListener("change", () => { x.classList.toggle("changed", x.value !== c.active[which].kind); updateBar(); });
      return x;
    };
    const picks = { policy: pick("policy"), forwarder: pick("forwarder") };
    const changed = () => Object.keys(picks).filter((w) => picks[w].value !== c.active[w].kind);
    setPending({
      dirty: () => changed().length > 0,
      plan: () => changed().map((w) => ({ method: "PUT", path: "/components/" + w, body: { kind: picks[w].value, config: {} } })),
    });
    const live = el("div");
    v.replaceChildren(el("fieldset", {}, el("legend", {}, "Components"),
      el("div", { class: "toolbar" }, el("label", {}, "Policy ", picks.policy), el("label", {}, "Forwarder ", picks.forwarder)),
      me.admin ? "" : el("p", { class: "muted" }, "Only an administrator of this node can change these settings.")), live);
    const draw = async () => {
      const r = await api("GET", "/router");
      learnNames(r);
      if (ctx.stale()) return;
      if (!r) { live.replaceChildren(el("p", {}, "The active forwarder has no status to show. Choose the 'dtn' forwarder above.")); return; }
      const c = r.counters;
      const tiers = Object.entries(r.store.by_tier).map(([k, n]) => k + " " + n).join(", ");
      const kv = (pairs) => table(["", ""], pairs);
      redraw(live,
        el("p", { class: "muted" }, "Refreshes every 2 s. Node " + (r.name ? r.name + " (" + r.node_id + ")" : r.node_id) + ", " + r.policy + " routing, " + r.mode + " mode, up " + dur(r.uptime_s) + "."),
        el("h3", {}, "Contacts"),
        r.contacts.length ? table(["Peer", "Carrier", "Link", "State", "Open for", "Last heard", "Sent", "Received", "In flight", "Retries"],
          r.contacts.map((x) => [nodeRef(x.peer), x.carrier, x.link,
            el("span", { class: x.state === "open" ? "ok" : "warn" }, x.state + (x.peer_is_leaf ? " (leaf)" : "")),
            dur(x.since_s), dur(x.last_heard_s) + " ago", x.bundles_sent, x.bundles_received, x.in_flight || "", x.retries]))
          : el("p", { class: "muted" }, "No contacts. Peers appear here when a link reaches another node."),
        el("h3", {}, "Links"),
        linkStatsTable(r.links),
        el("p", {}, "Internet gateways: " + gatewaySummary(r) + ". ", pageLink("gateways", "Gateways page")),
        el("h3", {}, "Held messages (" + r.store.held + " of " + r.store.limit + "; " + tiers + ")"),
        r.store.bundles.length ? table(["Id", "Origin", "Class", "To", "Label", "Tier", "Copies", "Hops", "Age", "Expires in"],
          r.store.bundles.map((b) => [b.id, b.own ? "this node" : "carried", b.class, b.to, LABEL[b.label] || b.label, b.tier, b.copies,
            b.hop_limit ? b.hops + " of " + b.hop_limit : b.hops, dur(b.age_s), dur(b.expires_in_s)]))
          : el("p", { class: "muted" }, "Nothing held."),
        el("h3", {}, "Cancels (" + r.tombstones.length + "; " + r.tombstones_refused + " refused for a bad signature)"),
        r.tombstones.length ? table(["Message", "Origin", "Lapses in"], r.tombstones.map((t) => [t.id, t.own ? "this node" : "relayed", dur(t.expires_in_s)]))
          : el("p", { class: "muted" }, "None."),
        el("h3", {}, "Traffic"),
        kv([["Originated here", c.originated], ["Delivered here", c.delivered_here], ["Stored to carry", c.stored_for_others],
          ["Sent / acknowledged", c.bundles_sent + " / " + c.bundles_acked], ["Ack time-outs", c.ack_timeouts],
          ["Duplicates / rejected / arrived expired", c.duplicates + " / " + c.rejected + " / " + c.arrived_expired],
          ["Bad signatures (bundles / cancels)", c.invalid + " / " + c.bad_cancel_signatures], ["Expired and dropped", c.expired_dropped],
          ["Cancels sent", c.cancels_sent], ["Refused by the link policy", c.refused_by_host],
          ["Frames in / out", c.frames_in + " / " + c.frames_out], ["Bytes in / out", c.bytes_in + " / " + c.bytes_out]]),
        el("h3", {}, "Router settings"),
        kv([["Channels received", r.channels.map((x) => x.name).join(", ")], ["Fan-out copy budget", r.fanout_copies],
          ["Hello refresh", r.hello_refresh_s + " s"], ["Next sequence number", r.next_seq], ["Kept on disk", r.persist ? "yes" : "no"],
          ["Policing", "demoted " + (r.policing.demoted_unsigned + r.policing.demoted_uncredentialed + r.policing.demoted_rate) + ", quota evictions " + r.policing.quota_evictions]]),
        el("details", {}, el("summary", {}, "Lifetimes per class"),
          table(["Class", "Unicast", "Fan-out"], r.lifetimes.map((x) => [x.class, dur(x.unicast_s), dur(x.fanout_s)]))));
    };
    await draw();
    every(ctx, 2000, draw);
  },
  // The radio log: stations worked on licence-free and amateur links (like a QSO log)
  // and a timeline of every frame sent or heard there.
  async radio(v, ctx) {
    let only = null;
    const status = { heard: ["heard", "warn", "Its frames reached this node; nothing shows it heard this node."],
      called: ["called", "muted", "This node sent to it; nothing of it reached this node."],
      "two-way": ["two-way (QSO)", "ok", "It sent frames addressed to this node and this node heard it."],
      confirmed: ["confirmed (QSL)", "ok", "It acknowledged a message this node sent it."] };
    const arrow = { sent: "\u2191 sent", received: "\u2193 received", overheard: "\u2193 overheard" };
    const when = (ms) => (ms ? new Date(ms).toLocaleString() : "");
    const ago = (s) => (s == null ? el("span", { class: "muted" }, "never") : dur(s) + " ago");
    const quality = (last, avg, unit) => (last == null ? el("span", { class: "muted" }, "not reported")
      : [Number(last).toFixed(1) + unit, avg != null ? el("span", { class: "muted" }, " (avg " + Number(avg).toFixed(1) + ")") : ""]);
    const draw = async () => {
      const r = await api("GET", "/radio-log?limit=500");
      if (ctx.stale()) return;
      if (!r) { v.replaceChildren(el("p", {}, "The active forwarder keeps no radio log. Choose the 'dtn' forwarder on the ", pageLink("router", "Router page"), ".")); return; }
      for (const x of r.stations) if (x.name) nodeNames[x.peer] = x.name;
      const tl = only ? r.timeline.filter((e) => e.peer === only) : r.timeline;
      const st = (x) => { const [t, c, why] = status[x.status] || [x.status, "", ""]; return el("span", { class: c, title: why }, t); };
      const pick = (id) => el("a", { href: "#", on: { click: (e) => { e.preventDefault(); only = only === id ? null : id; draw(); } } }, nodeRef(id));
      redraw(v,
        el("p", { class: "muted" }, "Refreshes every 5 s. Radio links: " +
          (r.radio_links.length ? r.radio_links.map((l) => l.id + " (" + l.carrier + (l.transmit ? "" : ", receive only") +
            (l.size_cap_bytes != null ? ", messages up to " + l.size_cap_bytes + " bytes" : "") + ")").join(", ") : "none up now") +
          ". Only mesh nodes appear, by the id their frames carry; no message content is logged."),
        el("h3", {}, "Stations (" + r.stations.length + ")"),
        el("p", {}, el("button", { class: "act", on: { click: downloadAdif } }, "Download ADIF"),
          el("span", { class: "muted" }, " Amateur contacts worked both ways, with a callsign and a known frequency, for your logging program.")),
        r.stations.length ? table(["Station", "Callsign", "Status", "Carriers", "Last link", "First heard", "Last heard", "Last sent", "SNR", "RSSI", "Frames in / out", "Overheard", "Messages in / out", "Confirmed / lost"],
          r.stations.map((x) => [pick(x.peer), x.callsign || "", st(x), x.carriers.join(", "), x.last_link, when(x.first_ms), ago(x.last_heard_s), ago(x.last_sent_s),
            quality(x.snr_db, x.avg_snr_db, " dB"), quality(x.rssi_dbm, x.avg_rssi_dbm, " dBm"),
            x.frames_received + " / " + x.frames_sent, x.overheard, x.bundles_received + " / " + x.bundles_sent,
            x.confirmed + " / " + x.lost + (x.loss != null ? " (" + Math.round(x.loss * 100) + "% lost)" : "")]))
          : el("p", { class: "muted" }, "No stations yet. Nodes appear here once a frame of theirs is heard, or this node sends to them, on a radio link."),
        el("p", { class: "muted" }, "SNR and RSSI: last frame, with the running average, where the radio reports them. Lost: messages sent to the station whose acknowledgement never came. Heard: only their frames reached this node. Called: this node sent, nothing came back. Two-way (QSO): they sent to this node and were heard. Confirmed (QSL): they acknowledged a message from this node. Click a station to show only its timeline."),
        el("h3", {}, "Timeline" + (only ? " with " : ""), only ? nodeRef(only) : "", only ? [" ", el("a", { href: "#", on: { click: (e) => { e.preventDefault(); only = null; draw(); } } }, "(show all)")] : ""),
        tl.length ? table(["When", "Link", "Direction", "Station", "Frame", "Bytes", "Signal"],
          tl.map((e) => [e.count > 1 ? when(e.at_ms) + " \u2013 " + new Date(e.last_ms).toLocaleTimeString() + " (\u00d7" + e.count + ")" : when(e.at_ms),
            e.link, arrow[e.dir] || e.dir, e.peer ? nodeRef(e.peer) : el("span", { class: "muted" }, "everyone"), e.kind, e.bytes,
            [e.snr_db != null ? e.snr_db.toFixed(1) + " dB" : "", e.rssi_dbm != null ? e.rssi_dbm + " dBm" : ""].filter(Boolean).join(", ")]))
          : el("p", { class: "muted" }, "Nothing sent or heard on radio links yet."),
        el("p", { class: "muted" }, "Newest first; " + r.timeline_kept + " of at most " + r.timeline_limit + " entries kept. Repeats of the same frame between the same stations fold into one line."));
    };
    await draw();
    every(ctx, 5000, draw);
  },
  async users(v, ctx) { await peopleTable(v, ctx); },
  async addperson(v) {
    v.replaceChildren(addPersonForm(),
      archiveForm("Keep a person's archive", "For someone who already has an identity (an .aegis file from a phone or another node) and wants to sign in here by name. They type their own password; this node checks it opens the file and does not keep it.", "/people/archive", "Keep it here", () => {}));
  },
  async me(v) {
    const [id, am, drv, mail] = await Promise.all([api("GET", "/persons/me/identity"), api("GET", "/amateur"), api("GET", "/drivers"), api("GET", "/mail")]);
    const onAir = am.enabled && am.own;
    const listed = el("input", { type: "checkbox" }); listed.checked = id.listed;
    listed.addEventListener("change", async () => {
      try { await api("PUT", "/persons/me/directory", { listed: listed.checked }); }
      catch { listed.checked = !listed.checked; return; }
      showOk(listed.checked ? "Listed: people here can find your address by name" : "Not listed: people need your full address");
    });
    const call = el("input", { value: id.callsign || "", size: 12, autocomplete: "off", id: "my-callsign" });
    // The SSID goes with the callsign on air, so it is offered to an admin unless this
    // station uses somebody else's callsign.
    const ssidHere = me.admin && (!am.enabled || am.own);
    const radios = ssidHere ? packetRadios(drv) : [];
    const ssids = radios.map((x) => ssidPicker(x, radios.length === 1 ? { id: "my-ssid" } : { "aria-label": "SSID of " + x.name }));
    const sentAs = radios.map((x, n) => [n ? ", " : "", radios.length > 1 ? x.name + " " : "", el("strong", {}, packetAddress(am, x.ssid))]);
    const saveCall = async () => {
      if (onAir && !call.value.trim() && !confirm("This node's amateur radio uses your callsign. Without it, amateur mode turns off. Go on?")) return;
      let r; try { r = await api("PUT", "/persons/me/callsign", { callsign: call.value.trim() }); } catch { return; }
      let ssidChanged = false;
      try { for (const x of ssids) if (await x.save()) ssidChanged = true; } catch { refreshSaved(); return; }
      showOk((!r.callsign ? "Saved: no callsign"
        : onAir ? "Saved: " + r.callsign + " is now on your messages and on air"
        : "Saved: your messages from this node are labelled as an amateur's")
        + (ssidChanged ? ". Save the configuration to keep the SSID after a restart." : ""));
      refreshSaved(); show("me", true);
    };
    v.replaceChildren(
      el("h2", {}, "Your address"),
      el("p", {}, addressLine(id.address)),
      el("p", { class: "muted" }, "Give people this whole address, number included: other people may have chosen the same name. They can scan the code below with the AegisMANET app or copy it from here."),
      qrCanvas(id.address_qr),
      table(["", ""], [["Sign-in name", id.handle], ["Fingerprint", id.fingerprint], ["Signed in until", new Date(me.person.expires_min * 60000).toLocaleString()]]),
      id.node_admin ? el("p", { class: "muted" }, "You are this node's own admin. This address reaches you by node id; it is never listed in a directory nor sent to other nodes.") : el("fieldset", {}, el("legend", {}, "Directory"),
        el("label", {}, listed, " List me in the directory, so people who know my name can find my address"),
        el("p", { class: "muted" }, "Your choice. It goes to the gateways, which share it across the mesh: anyone can then look up your name and see the addresses, full names and fingerprints listed under it. A node off the internet sends it over the mesh when it reaches a gateway. Gateway administrators can also change your listing, for example if you cannot come back.")),
      el("fieldset", {}, el("legend", {}, "Amateur callsign"),
        el("div", { class: "toolbar" }, el("label", { for: "my-callsign" }, "Your callsign"), call,
          ssids.length === 1 ? el("span", {}, el("label", { for: "my-ssid" }, "SSID on this node "), ssids[0].pick, " ", ssidHelp()) : "",
          ssids.length > 1 ? "" : el("button", { class: "act", on: { click: saveCall } }, "Save")),
        ssids.length > 1 ? [table(["Radio on this node", ["SSID ", ssidHelp()]], radios.map((x, n) => [x.name + (x.driver.on ? "" : " (off)"), ssids[n].pick])),
          el("p", {}, el("button", { class: "act", on: { click: saveCall } }, "Save"))] : "",
        el("p", { class: "muted" }, "Only if you hold an amateur radio licence. By entering it you declare that you do; nobody checks it. Messages you write here are then labelled as an amateur's, so amateur radio links can carry them on any day. Leave it empty if you have no licence. It applies at this node only, so enter it at each node you use."),
        onAir ? el("p", {}, "This node's amateur radio sends ", el("strong", {}, am.callsign), " on air. ", sentAs.length ? ["Packets are sent as ", sentAs, ". "] : "", "A change here changes it there too.",
          radios.length ? "" : [" An SSID can be added here once a packet radio is set up on the ", pageLink("drivers", "Drivers page"), "."])
          : me.admin ? el("p", { class: "muted" }, "To use it on air with this node's amateur radio, go to ", pageLink("policy", "Radio Policy"), ".") : ""),
      mailSettings(mail),
      id.kept ? downloadForm() : "",
      id.kept ? passwordForm() : "",
      id.kept
        ? el("details", {}, el("summary", {}, "Replace the copy of my archive kept here"),
          archiveForm("Replace my archive", "For example after your phone changed your archive. It must be yours; its password becomes the one to sign in here with.", "/persons/me/archive", "Replace", () => show("me")))
        : archiveForm("Keep my archive on this node", "This node does not keep your archive yet. Give it your .aegis file and its password, and you can sign in here with your name and password next time. The copy stays locked by your password.", "/persons/me/archive", "Keep it here", () => show("me")),
      el("button", { class: "act", on: { click: signOut } }, "Sign out"));
  },
  async directory(v) {
    const q = el("input", { placeholder: "name, e.g. Smith, jane.smith or Jane Smith", size: 32, "aria-label": "Name to look up" });
    const out = el("div");
    const find = async () => {
      const name = q.value.trim(); if (!name) return;
      await loadNames();
      const rs = await api("GET", "/directory?q=" + encodeURIComponent(name));
      const asked = lastHeaders && lastHeaders.get("x-aegis-asked-gateways") === "1";
      out.replaceChildren(rs.length
        ? table(["Address", "Full name", "Fingerprint", "Listed at", ""], rs.map((r) => [addressLine(r.address), r.full_name || "", r.fingerprint,
          r.at ? nodeRef(r.at, "gateway ") : "this node",
          el("button", { class: "act", on: { click: () => composeMessage("person", r.address) } }, "Message")]))
        : el("p", {}, "Nobody listed under " + name + ". The person may not have signed in where this node can see, or chose not to be listed: ask them for their full address."));
      if (rs.length > 1) out.prepend(el("p", { class: "warn" }, rs.length + " people chose this name. Check the fingerprint with the person before you rely on one."));
      if (asked) out.append(el("p", { class: "muted" }, "Also asked the nodes that keep the list of people. Over the internet the answer takes seconds, over radio it can take minutes: look up the same name again then."));
    };
    q.addEventListener("keydown", (e) => { if (e.key === "Enter") find(); });
    v.replaceChildren(
      el("p", {}, "Find someone's full address from their name. Anyone listed at any node can be found from every node that is connected to the mesh, over the internet or by radio."),
      q, " ", el("button", { class: "act", on: { click: find } }, "Look up"), out);
  },
  async events() { drawLog(); },
};

// ---- menu and navigation -----------------------------------------------------------
// In emergency mode the screen is kept to what most people need.
const settingsShown = () => !emergency || me.admin;

// Two levels: a few sections, each with its pages. The page is in the address (#/router),
// so reloading keeps it and Back goes to the previous page.
const MENU = [
  { id: "me", label: "My identity", pages: [["me", "My identity"]], when: () => !!me.person },
  { id: "messages", label: "Messages", pages: [["messages", "Inbox and send"], ["directory", "Find people"]] },
  { id: "setup", label: "Communications",
    pages: [["drivers", "Drivers", settingsShown], ["policy", "Radio Policy", settingsShown], ["frequencies", "Frequencies", settingsShown], ["radio", "Radio log", () => hasRadio]] },
  { id: "network", label: "Network", pages: [["status", "Overview"], ["gateways", "Gateways"], ["router", "Router"], ["links", "Links"]] },
  { id: "people", label: "People", pages: [["users", "People"], ["addperson", "Add people"]], when: () => me.admin },
  { id: "events", label: "Event log", pages: [["events", "Event log"]], when: () => me.admin },
];
// The sections and pages this person sees now, in order: messages first in an emergency.
function menu() {
  const order = emergency ? ["messages", "me", "setup", "network", "people", "events"] : ["me", "messages", "setup", "network", "people", "events"];
  return order.map((id) => MENU.find((g) => g.id === id))
    .filter((g) => !g.when || g.when())
    .map((g) => ({ ...g, pages: g.pages.filter(([, , ok]) => !ok || ok()) }))
    .filter((g) => g.pages.length);
}
// Pages that were renamed, so that old links and bookmarks still work.
const RENAMED = { mode: "policy" };
const pageInUrl = () => { const p = location.hash.replace(/^#\/?/, ""); return RENAMED[p] || p; };
const pageAllowed = (name) => menu().some((g) => g.pages.some(([p]) => p === name));
function defaultPage() { return emergency ? "messages" : me.person ? "me" : "status"; }
const lastInSection = {};
function drawTabs() {
  const groups = menu();
  const g = groups.find((x) => x.pages.some(([p]) => p === current));
  $("#tabs").replaceChildren(...groups.map((x) => {
    const b = el("button", { type: "button", on: { click: () => show(lastInSection[x.id] && x.pages.some(([p]) => p === lastInSection[x.id]) ? lastInSection[x.id] : x.pages[0][0]) } }, x.label);
    if (x === g) { b.classList.add("on"); b.setAttribute("aria-current", "true"); }
    return b;
  }));
  const sub = $("#subtabs");
  sub.classList.toggle("hidden", !g || g.pages.length < 2);
  sub.replaceChildren(...(g ? g.pages : []).map(([p, label]) => {
    const b = el("button", { type: "button", on: { click: () => show(p) } }, label);
    if (p === current) { b.classList.add("on"); b.setAttribute("aria-current", "page"); }
    return b;
  }));
  if (g) lastInSection[g.id] = current;
}
// A link to another page of the UI.
// What a message counts as on amateur links (Radio Policy page).
const LABEL = { amateur: "amateur", emergency: "emergency", service: "directory", unlabelled: "none" };
function pageLink(page, text) { return el("a", { href: "#/" + page }, text); }
window.addEventListener("hashchange", () => {
  if (!me) { if (location.hash.startsWith("#setup=")) firstRun(); return; }
  const p = pageInUrl();
  if (p === current) return;
  if (!pageAllowed(p) || !show(p)) history.replaceState(null, "", "#/" + current);
});

// Each show() gets a context; a page that is still loading when another is shown finds
// itself stale and draws nothing more, sets no pending changes and starts no timer.
let showSeq = 0;
let pageCtx = null;
function every(ctx, ms, f) {
  if (ctx.stale()) return;
  clearInterval(refreshTimer);
  refreshTimer = setInterval(() => { if (!ctx.stale() && !document.hidden) f().catch(() => {}); }, ms);
}
function show(name, force) {
  if (!pageAllowed(name)) name = defaultPage();
  if (!force && isDirty() && !confirm("This page has changes that are not applied. Leave and discard them?")) return false;
  setPending(null);
  clearInterval(refreshTimer); refreshTimer = null;
  current = name;
  const seq = ++showSeq;
  const ctx = pageCtx = { stale: () => seq !== showSeq, onMessage: null };
  if (location.hash !== "#/" + name) history.pushState(null, "", "#/" + name);
  drawTabs();
  for (const s of document.querySelectorAll(".view")) s.classList.add("hidden");
  const v = $("#v-" + name); v.classList.remove("hidden");
  views[name](v, ctx).catch((e) => {
    // The error was shown as a toast by api(); say so in the page too, with a way back.
    if (ctx.stale() || !e || e.message === "signed out") return;
    v.replaceChildren(el("div", { class: "loaderr" }, el("p", {}, "Could not load this page: " + e.message),
      el("button", { class: "act", on: { click: () => show(name, true) } }, "Try again")));
  });
  return true;
}

// Node events (Server-Sent Events): alerts, config changes for the "not saved" banner,
// message changes for the Messages page, and the Event log. The stream is opened again
// after it drops (a node restart, a network blip), so alerts keep coming.
let savedTimer, msgTimer;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
function onEvent(data) {
  let ev = null;
  try { ev = JSON.parse(data); } catch { /* shown raw in the log */ }
  const kind = ev && ev.event;
  if (kind === "alert") onAlert(ev);
  if (kind === "notice") onNotice(ev);
  if (kind === "config" || kind === "driver") { clearTimeout(savedTimer); savedTimer = setTimeout(refreshSaved, 300); }
  if (kind === "driver" || kind === "link" || kind === "link-down") checkRadio();
  if ((kind === "message" || kind === "message-state") && pageCtx && pageCtx.onMessage) {
    const f = pageCtx.onMessage; clearTimeout(msgTimer); msgTimer = setTimeout(f, 300);
  }
  if (kind === "program-output") logProgram(ev, Date.now());
  else { logNode.unshift([Date.now(), data]); logNode.length = Math.min(logNode.length, 300); }
  logChanged();
}
// The Event log: the node's own events, and what software TNCs print. Each has its own
// room, so a busy channel cannot push the node's events out. Newest first.
const logNode = [], logTnc = [];
let logTimer = null;
function logProgram(l, at) {
  // The same line can come from the stream and from what was kept.
  const id = l.at_ms + "/" + l.seq;
  if (logTnc.some((x) => x[2] === id)) return;
  logTnc.unshift([at, "[" + l.name + ": " + l.program + "] " + l.line, id]); logTnc.length = Math.min(logTnc.length, 300);
}
function logChanged() {
  if (current === "events" && !logTimer) logTimer = setTimeout(() => { logTimer = null; drawLog(); }, 250);
}
function drawLog() {
  const all = $("#log-tnc").checked ? [...logNode, ...logTnc].sort((a, b) => b[0] - a[0]) : logNode;
  $("#log").textContent = all.map(([at, t]) => new Date(at).toLocaleTimeString() + " " + t).join("\n");
}
$("#log-tnc").addEventListener("change", drawLog);
async function events() {
  // EventSource cannot send an Authorization header, so read the SSE stream with fetch.
  const sent = token;
  for (let delay = 2000; sent === token;) {
    eventsAbort = new AbortController();
    try {
      const r = await fetch("/api/v1/events", { headers: { Authorization: "Bearer " + sent }, signal: eventsAbort.signal });
      if (r.status === 401) { if (sent === token) signedOut(true); return; }
      if (!r.ok) throw new Error("HTTP " + r.status);
      $("#conn").classList.add("hidden");
      // What was printed before this page was open, such as why a TNC did not start.
      if (me.admin) api("GET", "/drivers/output").then((o) => { for (const l of o.lines) logProgram(l, l.at_ms); logTnc.sort((a, b) => b[0] - a[0]); logChanged(); }).catch(() => {});
      delay = 2000;
      const rd = r.body.getReader(); const dec = new TextDecoder(); let buf = "";
      for (;;) {
        const { value, done } = await rd.read(); if (done) break;
        buf += dec.decode(value, { stream: true }).replace(/\r\n?/g, "\n");
        let i; while ((i = buf.indexOf("\n\n")) >= 0) {
          const chunk = buf.slice(0, i); buf = buf.slice(i + 2);
          const data = chunk.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
          if (data) onEvent(data);
        }
      }
    } catch (e) {
      if (e && e.name === "AbortError") return;
    }
    if (sent !== token) return;
    $("#conn").classList.remove("hidden");
    await sleep(delay);
    delay = Math.min(delay * 2, 30000);
  }
}

// What each link carried (issue 72): airtime, queue, frames by kind, losses, slot.
function linkStatsTable(links) {
  const secs = (ms) => (ms / 1000).toFixed(1) + " s";
  const share = (ms, per) => (100 * ms / per).toFixed(1) + " %";
  const kinds = (m) => Object.entries(m || {}).map(([k, c]) => k + " " + c.frames).join(", ");
  return table(["Link", "Transmit", "Queue", "Airtime sent (min / hour)", "Heard (min / hour)", "Frames sent by kind", "Payload / overhead", "Ack time-outs / resends / given up", "Partials lost", "Not sent", "Slot"],
    links.map((l) => {
      const s = l.stats || { sent: {}, air_sent_ms: { minute: 0, hour: 0 }, air_heard_ms: { minute: 0, hour: 0 }, ack_timeouts: 0, resends: 0, flights_given_up: 0, partials_expired: 0, not_sent: 0, sent_payload_bytes: 0, sent_overhead_bytes: 0 };
      const q = l.queue;
      return [l.id,
        el("span", { class: l.transmit ? "ok" : "bad" }, l.transmit ? "yes" : (l.why_not_transmitting || "no")),
        q ? q.units + " units, " + q.bytes + " B" + (q.oldest_ms ? ", oldest " + dur(Math.round((Date.now() - q.oldest_ms) / 1000)) : "") + (q.air_budget_ms ? ", budget " + secs(q.air_used_ms) + " of " + secs(q.air_budget_ms) : "") : "",
        secs(s.air_sent_ms.minute) + " (" + share(s.air_sent_ms.minute, 60000) + ") / " + secs(s.air_sent_ms.hour) + " (" + share(s.air_sent_ms.hour, 3600000) + ")",
        secs(s.air_heard_ms.minute) + " / " + secs(s.air_heard_ms.hour),
        kinds(s.sent),
        s.sent_payload_bytes + " / " + s.sent_overhead_bytes + " B",
        s.ack_timeouts + " / " + s.resends + " / " + s.flights_given_up,
        s.partials_expired,
        el("span", { class: l.sending_problem ? "bad" : "" }, s.not_sent + (s.last_not_sent ? " (" + s.last_not_sent + ")" : "")),
        l.slot ? (l.slot.here ? "slot " + l.slot.here + " with " + (l.slot.partner || "?") : "calling channel") + (l.slot.held ? ", " + l.slot.held + " held" : "") : ""];
    }));
}

// A condition on a link (issue 72): shown until it clears.
function onNotice(n) {
  const box = $("#alerts");
  const key = (n.link || "") + "/" + n.condition;
  for (const row of box.querySelectorAll(".notice")) if (row.dataset.key === key) row.remove();
  if (n.cleared) return;
  const row = el("div", { class: "alert notice" },
    el("div", {}, el("b", {}, (n.link ? n.link + ": " : "") + n.condition.replace(/-/g, " ")), el("span", {}, n.detail)),
    el("button", { class: "act", on: { click: () => row.remove() } }, "Dismiss"));
  row.dataset.key = key;
  box.prepend(row);
}

// Alerts: a received message matched one of the node's alert rules. Sender and text come
// from the mesh, so they are only ever set as text.
let audioCtx = null;
function beep() {
  try {
    audioCtx = audioCtx || new AudioContext();
    const t = audioCtx.currentTime;
    for (const [i, f] of [880, 660, 880].entries()) {
      const o = audioCtx.createOscillator(); const g = audioCtx.createGain();
      o.frequency.value = f; g.gain.setValueAtTime(0.2, t + i * 0.25); g.gain.setValueAtTime(0, t + i * 0.25 + 0.2);
      o.connect(g).connect(audioCtx.destination); o.start(t + i * 0.25); o.stop(t + i * 0.25 + 0.2);
    }
  } catch {}
}
function onAlert(a) {
  const acts = a.actions || [];
  const who = a.sender_name ? a.sender_name + ": " : "";
  if (acts.includes("sound")) beep();
  if (acts.includes("notify") && "Notification" in window && Notification.permission === "granted") {
    try { new Notification(a.rule + " (" + a.class + ")", { body: who + a.excerpt, tag: a.id }); } catch {}
  }
  if (acts.includes("banner")) {
    const box = $("#alerts");
    const ask = "Notification" in window && Notification.permission === "default" && acts.includes("notify")
      ? el("button", { class: "act", on: { click: (e) => { Notification.requestPermission(); e.target.remove(); } } }, "Turn on notifications") : null;
    const row = el("div", { class: "alert" },
      el("div", {}, el("b", {}, a.rule), el("span", {}, who + a.excerpt)),
      ...(ask ? [ask] : []),
      el("button", { class: "act", on: { click: () => row.remove() } }, "Dismiss"));
    box.prepend(row);
    while (box.children.length > 5) box.lastChild.remove();
  }
}

// Emergency mode: forms first and fewer tabs. On by hand (drills), or by itself while the
// node's mode profile is an emergency one.
let formDefs = null;
let emergency = false;
let emergencyByNode = false;
function setEmergency(on) {
  emergency = on;
  document.body.classList.toggle("emergency", on);
  const b = $("#emergency-toggle");
  b.classList.toggle("on", on);
  b.setAttribute("aria-pressed", String(on));
  b.textContent = on ? "Emergency mode on" : "Emergency mode";
}

// The Radio log page is for nodes with a radio link, or a log from one.
let hasRadio = false;
async function checkRadio() {
  const rl = await api("GET", "/radio-log?limit=0").catch(() => null);
  const was = hasRadio;
  hasRadio = !!(rl && (rl.radio_links.length || rl.stations.length));
  if (me && was !== hasRadio) drawTabs();
}

async function start() {
  try { me = await api("GET", "/whoami"); } catch { $("#login").classList.remove("hidden"); return; }
  sessionStorage.setItem("am-token", token);
  $("#login").classList.add("hidden");
  $("#login-note").classList.add("hidden");
  const who = $("#who");
  who.textContent = (me.person ? me.person.address : me.name) + (me.admin ? " (admin)" : "");
  who.title = who.textContent;
  if (me.person) who.href = "#/me"; else who.removeAttribute("href");
  const [st] = await Promise.all([api("GET", "/status").catch(() => ({})), checkRadio()]);
  emergencyByNode = st.mesh_mode === "emergency";
  let pref = localStorage.getItem("am-emergency");
  // "Off" only overrides the emergency it was chosen in.
  if (pref === "0" && !emergencyByNode) { localStorage.removeItem("am-emergency"); pref = null; }
  setEmergency(pref === null ? emergencyByNode : pref === "1");
  $("#emergency-toggle").classList.remove("hidden");
  $("#sign-out").classList.remove("hidden");
  const asked = pageInUrl();
  show(asked && pageAllowed(asked) ? asked : defaultPage(), true);
  if (st.name) showNodeName(st.name);
  refreshSaved();
  events().catch(() => {});
}
// Boarding passes: a printed QR code (AMPASS: and Base45) that, with its password, signs
// a person in. A USB barcode scanner types it into the focused field, usually the name
// field, followed by Enter; a camera reads it where the browser can (BarcodeDetector,
// and camera access needs https or localhost).
const PASS_PREFIX = "AMPASS:";
let scannedPass = null;
const isPass = (t) => t.trim().toUpperCase().startsWith(PASS_PREFIX) && t.trim().length > 40;
// The handle printed in a pass, for showing whose it is (the node checks everything).
function passHandle(text) {
  const A = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";
  const s = text.trim().slice(PASS_PREFIX.length).toUpperCase();
  const out = [];
  for (let i = 0; i < s.length && out.length < 64; i += 3) {
    const g = [...s.slice(i, i + 3)].map((c) => A.indexOf(c));
    if (g.some((v) => v < 0)) return "";
    const n = g[0] + g[1] * 45 + (g.length > 2 ? g[2] * 2025 : 0);
    if (g.length > 2) out.push(n >> 8, n & 255); else out.push(n);
  }
  if (out.length < 5 || out[0] !== 65 || out[1] !== 77 || out[2] !== 80) return "";
  return String.fromCharCode(...out.slice(5, 5 + out[4]));
}
function setPass(text) {
  scannedPass = text.trim();
  $("#p-name").value = "";
  $("#p-name").classList.add("hidden");
  $("#p-pass-who").textContent = passHandle(scannedPass) || "scanned";
  $("#p-pass").classList.remove("hidden");
  $("#p-pw").focus();
}
function clearPass() {
  scannedPass = null;
  $("#p-pass").classList.add("hidden");
  $("#p-name").classList.remove("hidden");
  $("#p-name").focus();
}
$("#p-pass-clear").addEventListener("click", clearPass);
// A scanner types fast; take the pass once typing pauses or Enter comes.
let passTimer = null;
$("#p-name").addEventListener("input", () => {
  clearTimeout(passTimer);
  if (isPass($("#p-name").value)) passTimer = setTimeout(() => { if (isPass($("#p-name").value)) setPass($("#p-name").value); }, 200);
});
$("#p-name").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && isPass($("#p-name").value)) { e.preventDefault(); clearTimeout(passTimer); setPass($("#p-name").value); }
});
// A scanner that types into the password field by mistake.
$("#p-pw").addEventListener("input", () => {
  if (isPass($("#p-pw").value)) { const v = $("#p-pw").value; $("#p-pw").value = ""; setPass(v); }
});
let camStream = null;
function stopCam() {
  if (camStream) camStream.getTracks().forEach((t) => t.stop());
  camStream = null;
  $("#p-cam").classList.add("hidden");
}
if ("BarcodeDetector" in window && navigator.mediaDevices && window.isSecureContext) {
  $("#p-scan").classList.remove("hidden");
  $("#p-scan").addEventListener("click", async () => {
    let detector;
    try {
      detector = new BarcodeDetector({ formats: ["qr_code"] });
      camStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: "environment" } });
    } catch (e) { showErr("Cannot use the camera: " + e.message); stopCam(); return; }
    const v = $("#p-video");
    v.srcObject = camStream;
    $("#p-cam").classList.remove("hidden");
    await v.play().catch(() => {});
    while (camStream) {
      try {
        for (const code of await detector.detect(v)) {
          if (isPass(code.rawValue)) { stopCam(); setPass(code.rawValue); return; }
        }
      } catch (_) { /* frame not ready */ }
      await new Promise((r) => setTimeout(r, 250));
    }
  });
}
$("#p-cam-stop").addEventListener("click", stopCam);

// A person signs in by name and password (the node keeps their archive), with a
// boarding pass and its password, or with their archive file the first time.
$("#p-go").addEventListener("click", async () => {
  const f = $("#p-archive").files[0];
  const body = { password: $("#p-pw").value };
  if (scannedPass) {
    body.pass = scannedPass;
  } else if (f) {
    const bytes = new Uint8Array(await f.arrayBuffer());
    let bin = ""; for (let i = 0; i < bytes.length; i += 0x8000) bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
    Object.assign(body, { archive: btoa(bin), keep: $("#p-keep").checked, list_in_directory: $("#p-list").checked });
  } else {
    body.name = $("#p-name").value.trim();
    if (!body.name) { showErr("Type your name, or open \"This node does not have my archive yet\" and choose your archive file."); return; }
  }
  const card = $("#p-card-row").classList.contains("hidden") ? "" : $("#p-card").value.trim();
  if (card) body.card = card;
  $("#p-go").disabled = true;
  try {
    const r = await fetch("/api/v1/persons/sign-in", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok && d.needs_card) { $("#p-card-row").classList.remove("hidden"); $("#p-card").focus(); showErr(CARD_NEEDED); return; }
    if (!r.ok) { showErr(r.status === 401 ? (scannedPass ? "Wrong password for this boarding pass." : f ? (card ? "Wrong password or recovery code." : "Wrong password.") : "Unknown name or wrong password. If this node does not have your archive yet, sign in with the file. If you changed your password elsewhere (in the app or at another node), this node still has the older copy: use the password it had when you left it here, or sign in once with your current archive file to replace it.") : d.error || r.statusText); return; }
    $("#p-pw").value = ""; $("#p-card").value = ""; $("#p-card-row").classList.add("hidden");
    if (scannedPass) clearPass(); token = d.token; start();
  } finally { $("#p-go").disabled = false; }
});
$("#p-pw").addEventListener("keydown", (e) => { if (e.key === "Enter") $("#p-go").click(); });
// A person who lost their archive rebuilds it from the recovery code. Their address stays;
// every device of the old archive stops working.
$("#r-go").addEventListener("click", async () => {
  const pw = $("#r-pw").value;
  if (pw !== $("#r-pw2").value) { showErr("The two passwords differ."); return; }
  const body = { code: $("#r-code").value, password: pw, keep: $("#r-keep").checked, list_in_directory: $("#r-list").checked };
  const address = $("#r-address").value.trim(); if (address) body.address = address;
  if (!confirm("Recover with this code? Every phone, terminal and boarding pass of your old archive stops working, and the contacts and mail kept only in it are not recovered.")) return;
  $("#r-go").disabled = true;
  try {
    const r = await fetch("/api/v1/persons/recover", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const d = await r.json().catch(() => ({}));
    if (!r.ok) { showErr(d.error || r.statusText); return; }
    $("#r-code").value = $("#r-pw").value = $("#r-pw2").value = "";
    const save = () => download(d.file_name, d.archive);
    save();
    $("#r-out").replaceChildren(el("p", {}, "Recovered " + d.address + ". Your new archive, " + d.file_name + ", has downloaded ",
      el("button", { class: "act", on: { click: save } }, "Download again"), ". Keep it safe, apart from your recovery code, which stays the same." +
      ($("#r-keep").checked ? " This node keeps it too: sign in above with your name and new password." : "")));
    $("#p-name").value = d.address.split("@")[0];
  } finally { $("#r-go").disabled = false; }
});
firstRun().then((isNew) => { if (!isNew && token) start(); });
