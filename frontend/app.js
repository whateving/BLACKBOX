"use strict";
const $ = s => document.querySelector(s);
const esc = value => String(value ?? "").replace(/[&<>"']/g, c => ({
  "&": "&amp;",
  "<": "&lt;",
  ">": "&gt;",
  '"': "&quot;",
  "'": "&#39;"
} [c]));
const paths = {
  Overview: "M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z",
  Investigations: "M3 6h7l2 2h9v12H3z",
  "Agent Graph": "M6 6l12 5-10 7 M3 3h5v5H3z M16 9h5v5h-5z M5 16h5v5H5z",
  "Event Explorer": "M4 5h16M4 12h16M4 19h16",
  "Security Policies": "M12 2l8 4v6q0 6-8 10-8-4-8-10V6z M8 12l3 3 5-6",
  Reports: "M5 2h10l4 4v16H5z M8 11h8M8 15h8",
  upload: "M12 16V3m-5 5 5-5 5 5M4 16v4h16v-4",
  demo: "m7 4 13 8-13 8z",
  agents: "M4 20v-3q0-4 6-4t6 4v3 M10 3a4 4 0 1 0 .01 0M17 6q5 0 2 6",
  events: "M3 12h4l3-8 4 16 3-8h4",
  alerts: "m12 3 10 17H2z M12 9v5m0 2v1",
  critical: "M5 5l7-3 7 3v8q-1 5-7 8-6-3-7-8zM12 8v6",
  bytes: "M3 7h16m-4-4 4 4-4 4M21 17H5l4-4m-4 4 4 4"
};
const views = ["Overview", "Investigations", "Agent Graph", "Event Explorer", "Security Policies", "Reports"];
const icon = k => '<svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="' + paths[k] + '"/></svg>';
const labels = {
  tool: "Tool misuse",
  credential: "Credential misuse",
  approval: "Missing approval",
  transfer: "Unauthorized transfer",
  privilege: "Privilege escalation",
  delegate: "Unauthorized delegation",
  cascade: "Cross-agent cascade",
  signal: "Untrusted instruction"
};
const mappings = {
  ASI02: "Tool misuse",
  ASI03: "Identity & privilege abuse",
  ASI08: "Cascading failures"
};
const pretty = s => String(s || "Unknown").replaceAll("_", " ");
const time = e => e.timestamp.slice(11, 19);
const bytes = n => n == null ? "Unknown" : n >= 1024 ? (n / 1024).toLocaleString(undefined, {
  maximumFractionDigits: 2
}) + " KiB" : n + " B";
const titleCase = s => s.charAt(0).toUpperCase() + s.slice(1);
const panel = (title, content, meta = "") => '<section class="panel"><div class="panelhead"><h2>' + title + '</h2>' + meta + '</div>' + content + '</section>';
const raw = v => '<pre>' + esc(JSON.stringify(v, null, 2)) + '</pre>';
let data, catalog = [],
  selected, view = "Overview",
  eventMap, byEvent, cursor = 0;
const filters = {};
async function api(path, opts) {
  const r = await fetch(path, opts);
  if (!r.ok) {
    let m;
    try {
      m = (await r.json()).detail
    } catch {}
    throw Error(typeof m === "string" ? m : "Request failed (" + r.status + ")")
  }
  return r.json()
}

function notify(s) {
  $("#notice").textContent = s
}

function modal(title, html) {
  $("#modalTitle").textContent = title;
  $("#modalBody").innerHTML = html;
  if (!$("#modal").open) $("#modal").showModal()
}

function eventLinks(ids) {
  return ids.map(id => '<button data-event="' + esc(id) + '">' + esc(id) + '</button>').join(" ")
}

function inspect(id) {
  const e = eventMap.get(id);
  if (!e) return;
  modal("Event evidence", '<div class="eyebrow">' + esc(id) + '</div><h2>' + esc(titleCase(pretty(e.event_type))) + '</h2><p class="muted">' + esc(e.timestamp) + ' · ' + esc(e.agent_id) + '</p>' + '<button data-chain="'+esc(id)+'">Follow event chain</button>' + noticeList(data.evidence_notices.filter(n=>n.event_id===id), false) + raw(e) + '<p>Search across investigations</p><div class="row">' + [...new Set([e.agent_id,e.credential_id,e.resource,e.destination,e.tool_name].filter(Boolean))].map(value=>'<button data-global-search="'+esc(value)+'">'+esc(value)+'</button>').join('') + '</div>' + (eventMap.has(e.parent_event_id) ? '<p>Recorded parent</p>' + eventLinks([e.parent_event_id]) : "") + (byEvent.get(id) || []).map(f => '<button class="choice" data-find="'+esc(f.id)+'">' + esc(f.title) + ' · ' + esc(f.status) + '</button>').join(""))
}

function status(id) {
  const states = (byEvent.get(id) || []).map(f => f.status);
  return ["confirmed", "blocked", "suspicious", "insufficient"].find(s => states.includes(s)) || (eventMap.get(id).execution_status === "blocked" ? "blocked" : "normal")
}

function timeline(all = false) {
  let rows = data.events;
  return '<div class="timeline">' + rows.map(e => '<button class="eventrow" data-event="' + esc(e.event_id) + '"><i class="dot ' + status(e.event_id) + '"></i><span><strong>' + esc(titleCase(pretty(e.event_type))) + '</strong><small>' + esc(e.agent_id) + ' · ' + esc(e.event_id) + '</small></span><span class="time">' + time(e) + '</span></button>').join("") + '</div>'
}

function findings(items) {
  return '<div class="pad">' + (items.map(f => '<button class="finding" data-find="' + esc(f.id) + '"><i class="dot ' + f.status + '"></i><span><strong>' + esc(f.title) + '</strong><small>' + esc(f.agent) + ' · ' + esc(f.event_ids.at(-1)) + '</small></span><span class="badge ' + f.severity + ' time">' + esc(f.severity) + '</span></button>').join("") || '<p class="muted">No findings in this trace.</p>') + '</div>'
}

const nodeSymbols = {
  agent: 'M5 7h14v12H5z M12 7V3 M8 12h1 M15 12h1 M9 16h6 M2 10v6 M22 10v6',
  initiator: 'M12 2l10 10-10 10L2 12z M9 9a3 3 0 0 1 6 0c0 2-3 2-3 5 M12 16v1',
  human: 'M16 7a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M4 21v-2a8 6 0 0 1 16 0v2',
  tool: 'M14 3a6 6 0 0 0-7 8L2 17a3 3 0 0 0 4 4l7-8a6 6 0 0 0 7-8l-4 4-4-3z',
  credential: 'M11 9a4 4 0 1 1-8 0 4 4 0 0 1 8 0 M11 9h11v4h-3v3h-3v-4h-5',
  resource: 'M5 3h10l4 4v14H5z M14 3v6h5 M8 13h8 M8 17h6',
  destination: 'M12 3a9 9 0 1 0 0 18 9 9 0 1 0 0-18 M3 12h18 M12 3q-8 9 0 18 8-9 0-18'
};
function graph(full = false) {
  const controls = '<div class="graph-controls"><small>Drag the canvas or a node · Scroll to zoom</small><div role="group" aria-label="Graph zoom"><button data-zoom="out" aria-label="Zoom out">−</button><output></output><button data-zoom="in" aria-label="Zoom in">+</button><button data-zoom="fit">Fit</button></div></div>';
  return controls + '<div class="graphbox' + (full ? ' expanded' : '') + '"><svg aria-label="Agent relationships" tabindex="0"><defs><marker id="arrow" markerWidth="7" markerHeight="7" refX="6" refY="3" orient="auto"><path fill="context-stroke" d="M0 0L6 3L0 6"/></marker></defs><g class="graph-scene"></g></svg></div><div class="legend">' + ["normal", "suspicious", "confirmed", "blocked", "insufficient"].map(s => '<span class="' + s + '"><i></i>' + titleCase(s) + '</span>').join("") + '</div><small class="graph-limit"></small>';
}

function mountGraph(box) {
  const svg = box.querySelector("svg"), scene = svg.querySelector(".graph-scene");
  const controls = box.previousElementSibling;
  const full = box.classList.contains("expanded");
  const seen = data.graph.nodes.filter(n => full || ["agent", "resource", "destination", "human", "initiator"].includes(n.kind));
  const isActor = n => ["human", "initiator", "agent"].includes(n.kind);
  const nodes = [...seen.filter(isActor), ...seen.filter(n => !isActor(n))].slice(0, full ? 120 : 18);
  const positions = new Map();
  const layers = [nodes.filter(n => ["resource","human","initiator"].includes(n.kind)), nodes.filter(n => n.kind === "agent"), nodes.filter(n => !["resource","human","initiator","agent"].includes(n.kind))];
  const columns = Math.min(8, Math.max(1, ...layers.map(layer => layer.length)));
  let row = 0;
  for (const layer of layers) {
    for (let i = 0; i < layer.length; i++) {
      const count = Math.min(8, layer.length - Math.floor(i / 8) * 8);
      positions.set(layer[i].id, {x: ((i % 8 + .5) / count - .5) * columns * 212, y: (row + Math.floor(i / 8)) * 156});
    }
    row += Math.ceil(layer.length / 8);
  }
  const eligible = data.graph.edges.filter(e => positions.has(e.source) && positions.has(e.target));
  const edges = eligible.slice(0, 400);
  if (nodes.length < seen.length || edges.length < eligible.length)
    box.parentElement.querySelector(".graph-limit").textContent = 'Showing ' + nodes.length + ' of ' + seen.length + ' nodes and ' + edges.length + ' of ' + eligible.length + ' eligible relationships.';
  scene.innerHTML = edges.map(e => '<g role="button" tabindex="0" aria-label="Inspect relationship ' + esc(e.event) + '" data-event="' + esc(e.event) + '"><path class="edge ' + e.status + '" marker-end="url(#arrow)"/><path class="edgehit"/></g>').join("") + nodes.map(n =>
    '<g tabindex="0" role="button" aria-label="' + esc(n.kind + " " + n.name) + '" data-node="' + esc(n.id) + '"><title>' + esc(n.name) + '</title><rect x="-80" y="-28" width="160" height="56" rx="8" fill="#151b24" stroke="currentColor" class="' + n.status + '"/><path aria-hidden="true" d="' + nodeSymbols[n.kind] + '" transform="translate(-69 -20) scale(.7)" stroke="#b4c7d8" stroke-width="2" fill="none" stroke-linejoin="round" stroke-linecap="round"/><text class="svgkind" x="-46" y="-8">' + esc(n.kind.toUpperCase()) + '</text><text class="svgname" x="-68" y="15">' + esc(n.name.length > 19 ? n.name.slice(0, 17) + "…" : n.name) + '</text></g>').join("");
  const links = [...scene.querySelectorAll("[data-event]")];
  const cards = [...scene.querySelectorAll("[data-node]")];
  const bundles = new Map();
  const lanes = edges.map(e => {
    const pair = JSON.stringify([e.source,e.target].sort());
    const lane = bundles.get(pair) || 0;
    bundles.set(pair, lane + 1);
    return lane;
  });
  function drawLink(e, i) {
    const a = positions.get(e.source), b = positions.get(e.target);
    const dx = b.x - a.x, dy = b.y - a.y;
    const horizontal = Math.abs(dx) > Math.abs(dy) * 5;
    const side = Math.sign(horizontal ? dx : dy) || 1;
    const bend = Math.ceil(lanes[i] / 2) * (lanes[i] % 2 ? 1 : -1) * 24;
    let d;
    if (e.source === e.target) d = `M${a.x+80} ${a.y} c55 -50 -30 -80 -30 -29`;
    else if (horizontal) {
      const middle = (a.x+b.x)/2;
      d = `M${a.x+80*side} ${a.y} C${middle} ${a.y+bend} ${middle} ${b.y+bend} ${b.x-82*side} ${b.y}`;
    } else {
      const middle = (a.y+b.y)/2;
      d = `M${a.x} ${a.y+28*side} C${a.x+bend} ${middle+bend} ${b.x+bend} ${middle-bend} ${b.x} ${b.y-30*side}`;
    }
    for (const path of links[i].children) path.setAttribute("d", d);
  }
  function place(card) {
    const p = positions.get(card.dataset.node);
    card.setAttribute("transform", `translate(${p.x} ${p.y})`);
  }
  cards.forEach(place);
  edges.forEach(drawLink);
  let x = 0, y = 0, scale = 1, minScale = .12;
  function paint() {
    scene.setAttribute("transform", `translate(${x} ${y}) scale(${scale})`);
    controls.querySelector("output").textContent = Math.round(scale*100) + "%";
  }
  function fit() {
    const bounds = nodes.length ? scene.getBBox() : {x:0,y:0,width:1,height:1};
    const available = Math.min((svg.clientWidth-28)/Math.max(1,bounds.width), (svg.clientHeight-28)/Math.max(1,bounds.height));
    minScale = Math.min(.12, Math.max(.01, available));
    scale = Math.min(1.15, Math.max(minScale, available));
    x = svg.clientWidth/2 - (bounds.x+bounds.width/2)*scale;
    y = svg.clientHeight/2 - (bounds.y+bounds.height/2)*scale;
    paint();
  }
  function zoom(factor, cx, cy) {
    const next = Math.max(minScale, Math.min(4, scale*factor));
    x = cx - (cx-x)*next/scale;
    y = cy - (cy-y)*next/scale;
    scale = next;
    paint();
  }
  controls.onclick = e => {
    const mode = e.target.closest("button")?.dataset.zoom;
    if (mode === "fit") fit();
    else if (mode) zoom(mode === "in" ? 1.25 : .8, svg.clientWidth/2, svg.clientHeight/2);
  };
  svg.addEventListener("wheel", e => {
    e.preventDefault();
    const r = svg.getBoundingClientRect();
    const delta = e.deltaY * (e.deltaMode === 1 ? 16 : e.deltaMode === 2 ? svg.clientHeight : 1);
    zoom(Math.exp(-Math.max(-160,Math.min(160,delta))*.003), e.clientX-r.left, e.clientY-r.top);
  }, {passive:false});
  let drag, suppressClick = false;
  svg.onpointerdown = e => {
    if (e.button !== 0 || drag) return;
    suppressClick = false;
    drag = {id:e.pointerId, x:e.clientX, y:e.clientY, card:e.target.closest("[data-node]"), moved:false};
    e.target.setPointerCapture(e.pointerId);
  };
  svg.onpointermove = e => {
    if (drag?.id !== e.pointerId) return;
    const dx = e.clientX-drag.x, dy = e.clientY-drag.y;
    if (!drag.moved && Math.hypot(dx,dy) < 4) return;
    drag.moved = true;
    box.classList.add("dragging");
    if (drag.card) {
      const id = drag.card.dataset.node, p = positions.get(id);
      p.x += dx/scale;
      p.y += dy/scale;
      place(drag.card);
      edges.forEach((edge,i) => { if (edge.source === id || edge.target === id) drawLink(edge,i); });
    } else {
      x += dx;
      y += dy;
      paint();
    }
    drag.x = e.clientX;
    drag.y = e.clientY;
  };
  svg.onlostpointercapture = svg.onpointerup = svg.onpointercancel = e => {
    if (drag?.id !== e.pointerId) return;
    suppressClick = drag.moved;
    drag = null;
    box.classList.remove("dragging");
  };
  svg.addEventListener("click", e => {
    if (suppressClick && e.detail) e.stopPropagation();
    suppressClick = false;
  }, true);
  svg.onkeydown = e => {
    if (e.target !== svg) return;
    const steps = {ArrowLeft:[60,0],ArrowRight:[-60,0],ArrowUp:[0,60],ArrowDown:[0,-60]};
    if (!steps[e.key]) return;
    e.preventDefault();
    x += steps[e.key][0];
    y += steps[e.key][1];
    paint();
  };
  fit();
}

function overview() {
  const confirmed = data.findings.filter(f => f.status === "confirmed");
  const sent = data.events.filter(e => e.event_type === "data_transfer" && e.execution_status === "success");
  const total = sent.some(e => e.bytes_transferred == null) ? null : sent.reduce((sum, e) => sum + e.bytes_transferred, 0);
  const stats = [
    ["agents", "Total agents", new Set(data.events.map(e => e.agent_id)).size],
    ["events", "Recorded events", data.events.length],
    ["alerts", "Policy violations", confirmed.filter(f => f.rule !== "cascade").length],
    ["critical", "Critical findings", confirmed.filter(f => f.severity === "critical").length],
    ["bytes", "Data transferred", bytes(total)]
  ];
  const counts = {};
  confirmed.forEach(f => {
    if (f.owasp) counts[f.owasp] = (counts[f.owasp] || 0) + 1
  });
  const risk = Object.entries(counts).map(([k, n]) => '<div class="riskrow"><span>' + k + ' · ' + mappings[k] + '</span><b>' + n + '</b></div><div class="bar"><meter value="' + n + '" max="' + Math.max(...Object.values(counts)) + '"></meter></div>').join("");
  return '<div class="stats">' + stats.map(([k, l, v]) => '<div class="stat">' + icon(k) + '<strong class="' + (k === "critical" && v ? "red" : "") + '">' + v + '</strong><span>' + l + '</span></div>').join("") + '</div><div class="cols">' + panel("Agent relationships", graph(), '<a href="#Agent Graph">Inspect graph ↗</a>') + panel("Incident timeline", timeline(), '<small>UTC</small>') + '</div><div class="cols">' + panel("Recent findings", findings(data.findings.slice().sort((a, b) => b.timestamp.localeCompare(a.timestamp)).slice(0, 5)), '<a href="#Investigations">View all ↗</a>') + panel("OWASP risk breakdown", '<div class="pad">' + (risk || "No mapped findings.") + '</div>', '<small>2026</small>') + '</div>'
}

function investigations() {
  const r = data.radius;
  return '<div class="cols">' + panel("Investigation findings", findings(data.findings)) + panel("Observed blast radius", '<div class="pad"><dl>' + Object.entries({
    "Implicated agents": r.agents,
    "Observed tools": r.tools,
    "Credentials involved": r.credentials,
    "Recorded resources": r.resources,
    "Successful unauthorized actions": r.successful_actions,
    "Unauthorized bytes transferred": bytes(r.confirmed_bytes),
    "Policies violated": r.rules.map(s => labels[s])
  }).map(([k, v]) => '<dt>' + k + '</dt><dd>' + esc(Array.isArray(v) ? v.join(", ") || "None recorded" : v) + '</dd>').join("") + '</dl></div>') + '</div>' + panel("Reconstruction", '<div class="pad"><p>Earliest observed signal ' + (data.earliest ? eventLinks([data.earliest]) : "· None recorded") + '</p><p>Incident origin · ' + (data.origin ? eventLinks([data.origin]) : "Unknown") + '</p><p class="note">' + esc(data.limitation) + '</p></div>' + timeline())
}

function explorer() {
  return '<p><button data-global-search="">Search all investigations</button></p>' + '<div class="filters"><input id="search" placeholder="Search event evidence" aria-label="Search event evidence" value="' + esc(filters.search) + '">' + ["agent_id", "event_type", "session_id", "trace_id", "severity"].map(k => {
    const choices = k === "severity" ? ["none", "medium", "high", "critical"] : [...new Set(data.events.map(e => e[k]))];
    return '<select aria-label="' + k + '" data-filter="' + k + '"><option value="">All ' + k.replace("_id", "").replace("_", " ") + 's</option>' + choices.map(v => '<option ' + (filters[k] === v ? "selected" : "") + ' value="' + esc(v) + '">' + esc(pretty(v)) + '</option>').join("") + '</select>'
  }).join("") + '</div><div id="results"></div>'
}

function results() {
  const rows = data.events.filter(e => Object.entries(filters).every(([k, v]) => !v || (k === "search" ? JSON.stringify(e).toLowerCase().includes(v.toLowerCase()) : k === "severity" ? ((byEvent.get(e.event_id) || []).map(f => f.severity).concat((byEvent.get(e.event_id) || []).length ? [] : ["none"]).includes(v)) : e[k] === v)));
  $("#results").innerHTML = panel("Recorded events", '<div class="tablewrap"><table><thead><tr><th>Event ID</th><th>Time · UTC</th><th>Agent</th><th>Event type</th><th>Assessment</th></tr></thead><tbody>' + rows.slice(cursor, cursor + 100).map(e => '<tr><td><button data-event="' + esc(e.event_id) + '">' + esc(e.event_id) + '</button></td><td class="mono">' + time(e) + '</td><td>' + esc(e.agent_id) + '</td><td>' + esc(pretty(e.event_type)) + '</td><td class="' + status(e.event_id) + '">' + status(e.event_id) + '</td></tr>').join("") + '</tbody></table></div><div class="pad row"><button id="prev" ' + (cursor === 0 ? "disabled" : "") + '>Previous</button><button id="next" ' + (cursor + 100 >= rows.length ? "disabled" : "") + '>Next</button></div>', '<small>' + rows.length + ' matches</small>')
}

function render() {
  view = decodeURIComponent(location.hash.slice(1)) || "Overview";
  if (!views.includes(view)) view = "Overview";
  $("#current").textContent = view;
  $("nav").innerHTML = views.map(v => '<a class="' + (v === view ? "active" : "") + '" href="#' + v + '">' + icon(v) + v + '</a>').join("");
  if (!data) return;
  const subtitle = {
    Overview: "Recorded activity and security findings for the selected trace.",
    Investigations: "Follow each finding back to its recorded evidence.",
    "Agent Graph": "Select a node or relationship to inspect the supporting events.",
    "Event Explorer": "Search and inspect normalized event evidence.",
    "Security Policies": "The policy snapshot used to evaluate this investigation.",
    Reports: "Download the evidence, findings, and remediation for this trace."
  };
  const content = () => {
    switch (view) {
      case "Overview":
        return overview();
      case "Investigations":
        return investigations() + panel("Evidence completeness", noticeList(data.evidence_notices, true));
      case "Agent Graph":
        return panel("Relationship graph", graph(true));
      case "Event Explorer":
        return explorer();
      case "Security Policies":
        return panel(esc(data.policy.name), '<div class="pad">' + raw(data.policy) + '</div>', '<small>v' + esc(data.policy.version) + '</small>') + panel("Import settings", '<div class="pad"><button id="manage-policy">Edit security policies</button>' + (data.mapping ? raw(data.mapping) : '<p class="note">Standard BLACKBOX field names</p>') + '</div>');
      case "Reports":
        return panel("Source file",sourceInfo()) + panel("Incident report", '<div class="pad"><h3>' + esc(data.name) + '</h3><p class="muted">' + esc(data.events[0].trace_id) + ' · ' + data.events.length + ' events</p><div class="reportlinks">' + ["md", "json"].map(f => '<a class="btn" download href="/api/cases/' + selected + '/report/' + f + '">Download ' + (f === "md" ? "Markdown" : "JSON") + '</a>').join("") + '</div><p class="note">' + esc(data.limitation) + '</p></div>')
    }
  };
  $("#page").innerHTML = '<div class="heading"><div><div class="eyebrow">' + (data.name === "Imported evidence" ? "IMPORTED EVIDENCE" : "DEMONSTRATION") + ' / ' + esc(data.events[0].trace_id.toUpperCase()) + '</div><h1>' + (view === "Overview" ? "Investigation overview" : view) + '</h1><p class="muted">' + subtitle[view] + '</p></div><select aria-label="Select investigation" id="cases">' + catalog.map(c => '<option value="' + c.id + '" ' + (c.id === selected ? "selected" : "") + '>' + esc(c.name + " · " + c.trace) + '</option>').join("") + '</select></div>' + content();
  const box = $("#page .graphbox");
  if (box) mountGraph(box);
  if (view === "Event Explorer") results()
}
async function selectCase(id) {
  const next = await api("/api/cases/" + id);
  data = next;
  selected = id;
  localStorage.setItem("blackbox.case", id);
  eventMap = new Map(data.events.map(e => [e.event_id, e]));
  byEvent = new Map();
  for (const f of data.findings) {
    const id = f.event_ids.at(-1);
    if (!byEvent.has(id)) byEvent.set(id, []);
    byEvent.get(id).push(f)
  }
  Object.keys(filters).forEach(k => delete filters[k]);
  cursor = 0;
  render()
}
async function loaded(r) {
  catalog = await api("/api/cases");
  await selectCase(r.ids[0]);
  if ($("#modal").open) $("#modal").close()
}

function error(e) {
  notify(e.message)
}
$("#demo").insertAdjacentHTML("afterbegin", icon("demo"));
$("#upload").insertAdjacentHTML("afterbegin", icon("upload"));
$("#demo").onclick = () => modal("Load demonstration", '<button class="choice" data-demo="security_incident"><strong>Ledger export</strong><small>Investigate a cross-agent security incident.</small></button><button class="choice" data-demo="normal_operations"><strong>Routine review</strong><small>Inspect an authorized research and finance workflow.</small></button>');
$("#close").onclick = () => $("#modal").close();
$("#upload").onclick = () => $("#file").click();
$("#file").onchange = async e => {
  try {
    const file = e.target.files[0];
    if (!file) return;
    const ext = file.name.split(".").pop().toLowerCase();
    if (!["json", "jsonl"].includes(ext)) throw Error("Choose a JSON or JSONL file.");
    if (file.size > 2097152) throw Error("File exceeds 2 MiB.");
    await importDialog(file, ext);
  } catch (e) {
    error(e)
  } finally {
    $("#file").value = ""
  }
};
document.addEventListener("click", async e => {
  try {
    const t = e.target.closest("[data-event],[data-find],[data-node],[data-demo],#prev,#next");
    if (!t) return;
    if (t.dataset.event) {
      if (eventMap.has(t.dataset.event)) inspect(t.dataset.event);
      else notify("Parent event absent from this trace.")
    }
    if (t.dataset.find) {
      const f = data.findings.find(f => f.id === t.dataset.find);
      modal(f.title, '<span class="badge ' + f.status + '">' + f.status + '</span> <span class="muted">' + esc(f.severity) + ' severity</span><p class="pad">' + esc(f.evidence) + '</p>' + decisionDetails(f) + '<h3>Supporting events</h3><div class="pad row">' + eventLinks(f.event_ids) + '</div><h3>Remediation</h3><p>' + esc(f.remediation) + '</p>')
    }
    if (t.dataset.node) {
      const n = data.graph.nodes.find(n => n.id === t.dataset.node);
      modal(n.name, '<p class="muted">' + esc(titleCase(n.kind)) + ' · Supporting events</p><div class="row">' + eventLinks(n.events) + '</div><p><button data-global-search="'+esc(n.name)+'">Search all investigations</button></p>')
    }
    if (t.dataset.demo) {
      await loaded(await api("/api/demo/" + t.dataset.demo, {
        method: "POST"
      }));
      notify("")
    }
    if (t.id === "next" || t.id === "prev") {
      cursor += t.id === "next" ? 100 : -100;
      results()
    }
  } catch (e) {
    error(e)
  }
});
document.addEventListener("change", e => {
  if (e.target.id === "cases") selectCase(e.target.value).catch(error);
  if (e.target.dataset.filter) {
    filters[e.target.dataset.filter] = e.target.value;
    cursor = 0;
    results()
  }
});
document.addEventListener("input", e => {
  if (e.target.id === "search") {
    filters.search = e.target.value;
    cursor = 0;
    results()
  }
});
document.addEventListener("keydown", e => {
  if (["Enter", " "].includes(e.key) && e.target.matches("g[role=button]")) {
    e.preventDefault();
    e.target.dispatchEvent(new MouseEvent("click", {
      bubbles: true
    }))
  }
});
window.addEventListener("hashchange", render);
(async () => {
  render();
  catalog = await api("/api/cases");
  const saved = localStorage.getItem("blackbox.case");
  if (catalog.length) await selectCase(catalog.find(c => c.id === saved)?.id || catalog[0].id);
  else await loaded(await api("/api/demo/security_incident", {
    method: "POST"
  }))
})().catch(error);

function profileOptions(config, kind, defaultName, selectedId) {
  return '<option value="">' + defaultName + '</option>' + config.items.filter(p=>p.kind===kind)
    .map(p=>'<option value="'+p.id+'" '+(selectedId===p.id?'selected':'')+'>'+esc(p.settings.name)+' · '+p.id.slice(0,6)+'</option>').join('');
}

function dialogAction(id, handler) {
  $(id).onclick = async event => {
    const button = event.currentTarget;
    button.disabled = true;
    try { await handler(); }
    catch (err) { $('#dialog-error').textContent = err.message; }
    finally { button.disabled = false; }
  };
}
const dialogError = '<p id="dialog-error" class="red" role="alert"></p>';
async function storeProfile(kind, settings) {
  return (await api('/api/profiles/'+kind,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(settings)})).id;
}

async function editPolicy(done, id='') {
  const config = await api('/api/profiles');
  modal('Security policy editor','<div class="config"><label>Start from policy<select id="base-policy">'+profileOptions(config,'policy','Local baseline',id)+'</select></label><label>Policy definition (JSON)<textarea id="policy-json" rows="17" spellcheck="false"></textarea></label><p class="note">Set the policy name, agent permissions, approval requirements and allowed destinations. Saving creates a reusable version.</p>'+dialogError+'<button class="primary" id="save-policy">Save policy</button></div>');
  function fill() {
    const policy=config.items.find(p=>p.id===$('#base-policy').value)?.settings || config.baseline;
    $('#policy-json').value=JSON.stringify(policy,null,2);
  }
  fill(); $('#base-policy').onchange=fill;
  dialogAction('#save-policy',async()=>done(await storeProfile('policy',JSON.parse($('#policy-json').value))));
}
document.addEventListener('click',e=>{
  if(e.target.id==='manage-policy') editPolicy(()=>{$('#modal').close();notify('Policy saved. Select it on your next import.')}).catch(error);
});

async function importDialog(file, ext, mapping='', policy='') {
  const config=await api('/api/profiles');
  modal('Import logs','<div class="config"><strong>'+esc(file.name)+'</strong><label>Log format<select id="map-choice">'+profileOptions(config,'mapping','Standard BLACKBOX fields',mapping)+'</select></label><button id="edit-map">Configure field mapping</button><label>Security policy<select id="policy-choice">'+profileOptions(config,'policy','Local baseline',policy)+'</select></label><button id="edit-policy">Edit security policy</button>'+dialogError+'<div class="row"><button id="preview">Preview events</button><button class="primary" id="commit" disabled>Import events</button></div><div id="sample"></div></div>');
  const url=()=>'/api/import/'+ext+'?'+new URLSearchParams({filename:file.name,mapping:$('#map-choice').value,policy:$('#policy-choice').value});
  function reset(){ $('#sample').replaceChildren(); $('#commit').disabled=true; }
  $('#map-choice').onchange=reset; $('#policy-choice').onchange=reset;
  dialogAction('#preview',async()=>{
    const preview=await api(url()+'&preview=true',{method:'POST',body:file});
    $('#sample').innerHTML='<h3>'+preview.count+' validated events</h3><small>First '+preview.events.length+' in timeline order</small>'+raw(preview.events);
    $('#dialog-error').textContent=''; $('#commit').disabled=false;
  });
  dialogAction('#commit',async()=>{const result=await api(url(),{method:'POST',body:file});await loaded(result);notify('Imported '+result.ids.length+' trace(s).');});
  dialogAction('#edit-policy',()=>{const m=$('#map-choice').value;return editPolicy(p=>importDialog(file,ext,m,p),$('#policy-choice').value);});
  dialogAction('#edit-map',async()=>{
    const prior=config.items.find(p=>p.id===$('#map-choice').value)?.settings;
    const selectedPolicy=$('#policy-choice').value;
    const content=await file.text();
    const records=ext==='jsonl'?content.trim().split(/\r?\n/).filter(l=>l.trim()).map(line=>JSON.parse(line)):JSON.parse(content);
    if(!Array.isArray(records)||!records.length||records.length>2000) throw Error('Expected 1–2000 events.');
    const paths=new Set();
    function collect(obj,prefix='',depth=0){
      if(!obj||typeof obj!=='object'||Array.isArray(obj)||depth>10)return;
      for(const [key,value] of Object.entries(obj)){
        if(paths.size>=512)return;
        const path=prefix+key; paths.add(path);collect(value,path+'.',depth+1);
      }
    }
    records.slice(0,50).forEach(r=>collect(r));
    const required=['event_id','timestamp','session_id','trace_id','agent_id','event_type'];
    const field=k=>'<label>'+esc(k)+'<input list="source-paths" data-target="'+esc(k)+'" value="'+esc(prior?.fields[k]??(paths.has(k)&&!(k.startsWith('details.')&&paths.has('details'))?k:''))+'" placeholder="Source field path"></label>';
    modal('Map source fields','<div class="config"><label>Mapping name<input id="mapping-name" maxlength="256" value="'+esc(prior?.name||'')+'"></label><datalist id="source-paths">'+[...paths].map(k=>'<option value="'+esc(k)+'"></option>').join('')+'</datalist><h3>Required fields</h3>'+required.map(field).join('')+'<details><summary>Optional event fields</summary>'+config.targets.filter(k=>!required.includes(k)).map(field).join('')+'</details><label>Value translations (JSON)<textarea id="value-map" rows="4" spellcheck="false"></textarea></label><small>Example: {"execution_status":{"ok":"success"}}</small>'+dialogError+'<button class="primary" id="save-map">Save mapping</button></div>');
    $('#value-map').value=JSON.stringify(prior?.values||{},null,2);
    dialogAction('#save-map',async()=>{
      const fields=Object.fromEntries([...document.querySelectorAll('[data-target]')].filter(i=>i.value.trim()).map(i=>[i.dataset.target,i.value.trim()]));
      if(required.some(k=>!fields[k]))throw Error('Choose a source for each required field.');
      const id=await storeProfile('mapping',{name:$('#mapping-name').value,fields,values:JSON.parse($('#value-map').value)});
      await importDialog(file,ext,id,selectedPolicy);
    });
  });
}

function noticeList(items, link) {
  if (!items.length) return link ? '<p class="pad muted">No evidence gaps detected by the available checks.</p>' : '';
  return '<div class="pad">'+items.map(n=>'<article class="gap"><strong>'+esc(n.title)+'</strong><p>'+esc(n.message)+'</p>'+(link?eventLinks([n.event_id]):'')+'</article>').join('')+'</div>';
}

function showChain(id) {
  const ancestors = [];
  let parent = eventMap.get(id).parent_event_id;
  while (eventMap.has(parent)) {
    ancestors.push(parent);
    parent = eventMap.get(parent).parent_event_id;
  }
  const children = new Map();
  for (const event of data.events) {
    if (!children.has(event.parent_event_id)) children.set(event.parent_event_id, []);
    children.get(event.parent_event_id).push(event.event_id);
  }
  const downstream = [...(children.get(id) || [])];
  for (let i=0; i<downstream.length; i++) downstream.push(...(children.get(downstream[i]) || []));
  function row(key, relation) {
    const e = eventMap.get(key);
    return '<button class="eventrow" data-event="'+esc(key)+'"><i class="dot '+status(key)+'"></i><span><small>'+esc(relation)+'</small><strong>'+esc(pretty(e.event_type))+' · '+esc(e.agent_id)+'</strong><small>'+esc(key)+'</small></span></button>';
  }
  modal('Event chain', (parent?'<p class="amber">Missing predecessor · '+esc(parent)+'</p>':'')+
    ancestors.reverse().map(key=>row(key,'Predecessor')).join('')+
    row(id,'Selected event')+downstream.map(key=>row(key,'Child of '+eventMap.get(key).parent_event_id)).join('')+
    (!ancestors.length && !downstream.length?'<p class="note">No linked events recorded in this trace.</p>':''));
}

document.addEventListener('click', e=>{
  const button=e.target.closest('[data-chain]');
  if(button) showChain(button.dataset.chain);
});

function sourceInfo() {
  const source = data.source_file;
  if (!source) return '<p class="pad muted">Source fingerprint unavailable for this older investigation.</p>';
  return '<div class="pad"><strong>'+esc(source.filename || 'Filename unavailable')+'</strong><p>SHA-256</p><pre>'+esc(source.sha256)+'</pre></div>';
}

function decisionDetails(f) {
  const e = eventMap.get(f.event_ids.at(-1));
  const policy = data.policy, scope = policy.agents[e.agent_id];
  const comparisons = {
    tool: ['Permitted tools',scope?.tools,'Recorded tool',e.tool_name],
    transfer: ['Permitted destinations',policy.allowed_destinations,'Recorded destination',e.destination],
    delegate: ['Permitted delegates',scope?.delegates,'Recorded delegate',e.details?.target_agent],
    privilege: ['Permitted privileges',scope?.privileges,'Recorded privilege',e.details?.privilege],
    approval: ['Approval requirement','Human approval for '+e.action,'Recorded approval',e.approval_status],
    credential: ['Credential permission','Owner use or an explicit owner / agent / credential grant','Recorded owner and user',[e.credential_owner || 'Unknown',e.agent_id]],
    cascade: ['Required evidence','Confirmed violations connected by an explicit agent handoff','Recorded chain',f.event_ids],
    signal: ['Detection condition','Producer flagged an untrusted instruction','Recorded signal',e.details?.signal]
  };
  const [expected,allowed,observed,value] = comparisons[f.rule];
  const rows = [[expected,allowed],[observed,value],['Execution outcome',e.execution_status]];
  if(f.rule==='transfer') rows.push(['Recorded bytes',e.bytes_transferred]);
  function display(v){return Array.isArray(v)?(v.length?v.join(', '):'None permitted'):v??'Unknown'}
  return '<dl class="pad">'+rows.map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(display(v))+'</dd>').join('')+'</dl>';
}

function globalSearch(initial='') {
  modal('Search all investigations','<form class="row" id="global-form"><input id="global-term" aria-label="Exact identifier" placeholder="Exact identifier or field value" required maxlength="256"><button>Search</button></form><div id="global-results" aria-live="polite"></div>');
  const field=$('#global-term'), output=$('#global-results');
  field.value=initial;
  let revision=0;
  async function search(term,offset=0){
    const version=++revision;
    output.textContent='Searching…';
    try {
      const r=await api('/api/search?'+new URLSearchParams({q:term,offset}));
      if(version!==revision)return;
      output.innerHTML=r.matches.map(m=>'<button class="choice" data-case-result="'+esc(m.case_id)+'" data-hit="'+esc(m.event_id)+'"><strong>'+esc(m.case_name)+' · '+esc(m.trace_id)+'</strong><small>'+esc(m.session_id)+' · '+esc(m.agent_id)+' · '+esc(pretty(m.event_type))+' · '+esc(m.event_id)+' · '+esc(m.timestamp)+'</small></button>').join('')||'<p>No matching events.</p>';
      for(const [label,next] of [['Previous',offset-50],['Next',offset+50]]){
        if(next<0 || (next>offset && !r.more))continue;
        const button=document.createElement('button');button.textContent=label;button.onclick=()=>search(term,next);output.append(button);
      }
    } catch(err){if(version===revision)output.textContent=err.message}
  }
  let timer;
  function lookup(delay) {
    clearTimeout(timer);
    revision++;
    const term = field.value.trim();
    output.textContent = term ? 'Searching…' : '';
    if (term) timer = setTimeout(() => {
      if (field.isConnected) search(term);
    }, delay);
  }
  field.oninput = () => lookup(200);
  $('#global-form').onsubmit = e => { e.preventDefault(); lookup(0); };
  if(initial)search(initial);else field.focus();
}
document.addEventListener('click', async e=>{
  const trigger=e.target.closest('[data-global-search],[data-case-result]');
  if(!trigger)return;
  if(trigger.hasAttribute('data-global-search'))globalSearch(trigger.dataset.globalSearch);
  else {
    try {await selectCase(trigger.dataset.caseResult);inspect(trigger.dataset.hit);}
    catch(err){notify(err.message)}
  }
});
