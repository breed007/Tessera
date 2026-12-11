"use strict";

const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
let me = null;

// mutate guards a destructive/async action against double-submit: a second call
// while one is in flight is ignored, so rage-clicking Forget/Merge/bulk fires once.
let mutating = false;
async function mutate(fn) {
  if (mutating) return;
  mutating = true;
  try { await fn(); } finally { mutating = false; }
}

async function api(method, path, body) {
  const opts = { method, headers: {} };
  if (body !== undefined) { opts.headers["Content-Type"] = "application/json"; opts.body = JSON.stringify(body); }
  const r = await fetch(path, opts);
  if (r.status === 401) { showLogin(); throw new Error("unauthorized"); }
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || r.statusText);
  return r.json().catch(() => null);
}
const getJSON = (p) => api("GET", p);
const post = (p, b) => api("POST", p, b ?? {});

function fmtTime(t) { if (!t || t.startsWith("0001")) return "—"; return new Date(t).toLocaleString(); }
// uptimePct formats an availability ratio (0–1, or -1/null = unknown) as a %.
function uptimePct(r) {
  if (r == null || r < 0) return "—";
  return (r * 100).toFixed(r >= 0.999 ? 0 : 1) + "%";
}

let iconCache = null;
async function loadIcons(force) { if (force || !iconCache) iconCache = await getJSON("/api/icons"); return iconCache; }

// ── auth ─────────────────────────────────────────────────────────────────────

// ── appearance (light / dark / system, text size, density) ──────────────────
// appearance.js has already painted the last choice this browser saw. Signed
// in, the account is the source of truth: its saved choice wins, and a choice
// made before sign-in is carried onto an account that has none yet. Before
// sign-in the choice stays in this browser only.

// savePrefs stores the full preference set on the signed-in account. A token
// or the insecure open mode has no account (403); the choice then stays in
// this browser, which is all the fallback there is.
async function savePrefs(prefs) {
  if (!me) return;
  try {
    await fetch("/api/me/preferences", {
      method: "PUT", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ appearance: prefs.appearance, text_size: prefs.text_size, density: prefs.density }),
    });
  } catch { /* offline: the local copy still applies */ }
}

function syncPrefs() {
  const A = window.TesseraAppearance;
  const carry = A.reconcile(me.preferences);
  if (carry) savePrefs(carry);
  A.renderSwitch($("appearance-switch"), savePrefs);
}

async function showAuth() {
  window.TesseraAppearance.renderSwitch($("login-appearance"));
  $("login").classList.remove("hidden");
  let st = { first_run: false, token_required: false };
  try { st = await fetch("/api/setup/status").then((r) => r.json()); } catch {}
  $("setup-form").classList.toggle("hidden", !st.first_run);
  $("login-form").classList.toggle("hidden", st.first_run);
  $("su-token-row").classList.toggle("hidden", !st.token_required);
  (st.first_run ? (st.token_required ? $("su-token") : $("su-user")) : $("login-user")).focus();
}
function showLogin() { showAuth(); }
function hideLogin() { $("login").classList.add("hidden"); }

$("login-form").onsubmit = async (e) => {
  e.preventDefault();
  $("login-error").textContent = "";
  try {
    await fetch("/api/login", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ username: $("login-user").value, password: $("login-pass").value }),
    }).then((r) => { if (!r.ok) throw 0; });
    location.reload();
  } catch { $("login-error").textContent = "Invalid username or password"; }
};

$("setup-form").onsubmit = async (e) => {
  e.preventDefault();
  $("setup-error").textContent = "";
  try {
    const r = await fetch("/api/setup", {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: $("su-token").value.trim(), username: $("su-user").value.trim(), password: $("su-pass").value }),
    });
    if (!r.ok) throw new Error((await r.json().catch(() => ({}))).error || "setup failed");
    location.reload();
  } catch (err) { $("setup-error").textContent = err.message; }
};

function renderUserbar() {
  // Navigation lives in the rail; the top bar keeps search, appearance and
  // the account.
  for (const el of document.querySelectorAll(".admin-only")) el.classList.toggle("hidden", !me.is_admin);
  $("nav-search").innerHTML = `${window.TesseraIcons.svg("search")}<span>Find a device, address, MAC or vendor</span><kbd>⌘K</kbd>`;
  $("nav-search").onclick = () => openPalette();
  $("userbar").innerHTML = `<b>${esc(me.username)}</b><span class="role">${esc(me.role)}</span><button type="button" class="signout" id="nav-logout">Sign out</button>`;
  $("nav-logout").onclick = async () => { await post("/api/logout"); window.TesseraAppearance.forgetChoice(); location.reload(); };
  for (const b of document.querySelectorAll("#rail [data-drill]")) b.onclick = () => openDrill(b.dataset.drill);
}

// ── inventory (unchanged behavior, admin-gated annotation) ───────────────────

async function refresh() {
  let summary, hosts;
  try {
    [summary, hosts] = await Promise.all([getJSON("/api/summary"), getJSON("/api/hosts")]);
  } catch (e) {
    toast("Couldn't load inventory: " + e.message);
    return; // keep whatever's on screen rather than blanking it
  }
  renderRailCounts(summary); renderHosts(hosts); renderDevices(hosts, summary.open_conflicts);
  renderTrends();
  refreshKeepOutCounts();
  refreshSince();
  // The rail lists networks on every screen, not only the network floor.
  if (currentView === "network") refreshNetwork();
  else loadRail().catch(() => { if (!net.subnets.length) renderRail(); });
  paletteSubnets = null; // re-fetch subnets/services on next palette open
}

// ── trend charts (hand-rolled SVG, no deps) ──────────────────────────────────
// sparkLine draws a filled line chart from [{t,v}] points into a viewBox.
function sparkLine(points, opts) {
  const o = Object.assign({ w: 300, h: 90, pad: 6, color: "var(--ink)", fmt: (v) => v }, opts || {});
  if (!points || points.length === 0) return `<div class="chart-empty">no data yet</div>`;
  const xs = points.map((p) => new Date(p.t).getTime());
  const ys = points.map((p) => p.v);
  const x0 = Math.min(...xs), x1 = Math.max(...xs), y1 = Math.max(...ys, 1);
  const W = o.w, H = o.h, P = o.pad;
  const sx = (x) => x1 === x0 ? W / 2 : P + (x - x0) / (x1 - x0) * (W - 2 * P);
  const sy = (y) => H - P - (y / y1) * (H - 2 * P);
  // A single point: render a flat line.
  const pts = points.length === 1 ? [{ x: P, y: sy(ys[0]) }, { x: W - P, y: sy(ys[0]) }] : points.map((p, i) => ({ x: sx(xs[i]), y: sy(ys[i]) }));
  const line = pts.map((p, i) => `${i ? "L" : "M"}${p.x.toFixed(1)},${p.y.toFixed(1)}`).join(" ");
  const area = `${line} L${pts[pts.length - 1].x.toFixed(1)},${H - P} L${pts[0].x.toFixed(1)},${H - P} Z`;
  const last = ys[ys.length - 1];
  return `<svg class="spark" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">
    <path d="${area}" fill="${o.color}" opacity="0.12"/>
    <path d="${line}" fill="none" stroke="${o.color}" stroke-width="2"/>
    <circle cx="${pts[pts.length - 1].x.toFixed(1)}" cy="${pts[pts.length - 1].y.toFixed(1)}" r="3" fill="${o.color}"/>
  </svg><div class="chart-foot"><span>${o.fmt(ys[0])}</span><b>${o.fmt(last)}</b></div>`;
}

// utilBars draws horizontal utilization bars for subnets.
function utilBars(subnets) {
  if (!subnets || !subnets.length) return `<div class="chart-empty">no subnets</div>`;
  return `<div class="ubars">${subnets.slice(0, 8).map((s) => {
    const pct = Math.round((s.utilization || 0) * 100);
    const col = "var(--ink)"; // a number in a column says how full; cinnabar is for findings
    return `<div class="ubar"><span class="ubar-l mono">${esc(s.name || s.cidr)}</span>
      <span class="ubar-track"><span class="ubar-fill" style="width:${s.total ? pct : 0}%;background:${col}"></span></span>
      <span class="ubar-v">${s.total ? pct + "%" : "—"} <span class="muted-note">(${s.used}${s.total ? "/" + s.total : ""})</span></span></div>`;
  }).join("")}</div>`;
}

// ── activity feed (the "what changed" history) ───────────────────────────────
const EVENT_KINDS = {
  new_device:     { icon: "🆕", label: "New device" },
  device_offline: { icon: "🔴", label: "Went offline" },
  device_online:  { icon: "🟢", label: "Back online" },
  ip_changed:     { icon: "🔀", label: "IP changed" },
  conflict:       { icon: "⚠️", label: "Conflict" },
  risky_service:  { icon: "🛡️", label: "Risky service" },
};
// Kinds added in 2.0 (U4). They show in the feed but get no filter chip of
// their own; the changes view groups them.
const EVENT_KINDS_2 = {
  kind_changed: "Kind changed", model_changed: "Model changed", os_changed: "Operating system changed", name_changed: "Name changed",
  exclusion_added: "Exclusion added", exclusion_removed: "Exclusion removed", exclusion_approved: "Exclusion approved",
  collector_collapsed: "Collector collapsed", collector_unreachable: "Collector unreachable", collector_partial: "Collector read in part",
  collector_recovered: "Collector recovered", collector_accepted: "Collector count accepted",
  collector_flapping: "Collector flapping", collector_steady: "Collector steady",
};
let activityKind = "";

async function renderActivity() {
  const body = $("activity-body");
  const path = "/api/events?limit=300" + (activityKind ? "&kind=" + encodeURIComponent(activityKind) : "");
  let data;
  try { data = await getJSON(path); } catch (e) { body.innerHTML = `<p class="muted-note">Couldn't load activity: ${esc(e.message)}</p>`; return; }
  const events = data.events || [];

  const chip = (k, label) => `<button class="act-chip ${activityKind === k ? "on" : ""}" data-kind="${k}">${label}</button>`;
  const filters = `<div class="act-filters">${chip("", "All")}${Object.entries(EVENT_KINDS).map(([k, m]) => chip(k, m.icon + " " + m.label)).join("")}</div>`;

  const rows = events.length ? events.map((ev) => {
    const m = EVENT_KINDS[ev.kind] || { icon: "•", label: EVENT_KINDS_2[ev.kind] || ev.kind };
    const delta = ev.old && ev.new ? ` <span class="mono">${esc(ev.old)}</span> → <span class="mono">${esc(ev.new)}</span>` : "";
    return `<div class="act-row" data-host="${esc(ev.stable_id)}">
      <span class="act-ico" title="${esc(m.label)}">${m.icon}</span>
      <span class="act-msg">${esc(ev.message || m.label)}${delta}</span>
      <span class="act-time" title="${esc(ev.at)}">${fmtTime(ev.at)}</span>
    </div>`;
  }).join("") : `<p class="muted-note">No changes recorded yet${activityKind ? " for this filter" : ""}. Tessera logs devices appearing, going offline, changing IP, and new conflicts/risky services as they happen.</p>`;

  body.innerHTML = `<h2>Activity</h2>
    <p class="muted-note">Everything that's changed on your network, newest first. This is also available over the API (<span class="mono">/api/events?since=&lt;cursor&gt;</span>) for incremental sync.</p>
    ${filters}<div class="act-feed">${rows}</div>`;

  for (const c of body.querySelectorAll(".act-chip")) c.onclick = () => { activityKind = c.dataset.kind; renderActivity(); };
  for (const r of body.querySelectorAll(".act-row")) {
    const id = r.dataset.host;
    if (id) r.onclick = () => openHost(id);
  }
}

// ── system health ────────────────────────────────────────────────────────────
function fmtBytes(n) {
  if (!n) return "0 B";
  const u = ["B", "KB", "MB", "GB", "TB"]; let i = 0;
  while (n >= 1024 && i < u.length - 1) { n /= 1024; i++; }
  return (i === 0 ? n : n.toFixed(1)) + " " + u[i];
}
function fmtUptime(s) {
  s = Math.max(0, s | 0);
  const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
  if (d) return `${d}d ${h}h`;
  if (h) return `${h}h ${m}m`;
  return `${m}m`;
}
async function renderSystem() {
  const body = $("system-body");
  let d;
  try { d = await getJSON("/api/system"); } catch (e) { body.innerHTML = `<h2>System</h2><p class="muted-note">Couldn't load system info: ${esc(e.message)}</p>`; return; }
  const tile = (label, val, warn) => `<div class="sys-tile ${warn ? "warn" : ""}"><div class="sys-val">${esc(String(val))}</div><div class="sys-lbl">${esc(label)}</div></div>`;

  const badge = (st) => {
    const cls = st.state === "ok" ? "ok" : st.state === "error" ? "err" : "idle";
    const dot = st.state === "idle" ? "○" : "●";
    return `<span class="status-badge ${cls}">${dot} ${esc(st.state)}</span>`;
  };
  const cols = (d.collectors || []).map((c) => `<tr>
    <td class="mono">${esc(c.name)}</td><td>${badge(c)}</td>
    <td>${c.last_run && !String(c.last_run).startsWith("0001") ? fmtTime(c.last_run) : "—"}</td>
    <td class="muted-note">${esc(c.state === "error" ? (c.err || "error") : (c.detail || ""))}</td></tr>`).join("");

  body.innerHTML = `<h2>System</h2>
    <p class="muted-note">Is Tessera working? Collector health, data volume, and build — at a glance.</p>
    <div class="sys-tiles">
      ${tile("Uptime", fmtUptime(d.uptime_seconds))}
      ${tile("Database", fmtBytes(d.db_size_bytes))}
      ${tile("Observations", (d.observations_total || 0).toLocaleString())}
      ${tile("Changes logged", (d.events_total || 0).toLocaleString())}
      ${tile("Dropped (backpressure)", (d.dropped || 0).toLocaleString(), d.dropped > 0)}
      ${tile("Hosts", d.hosts || 0)}
      ${tile("Addresses", d.addresses || 0)}
      ${tile("Services", d.services || 0)}
      ${tile("Subnets", d.subnets || 0)}
      ${tile("Conflicts", d.conflicts || 0, d.conflicts > 0)}
    </div>
    <h3>Collectors <span class="badge">${(d.collectors || []).length}</span></h3>
    ${d.collectors && d.collectors.length
      ? `<table class="obs"><thead><tr><th>Collector</th><th>State</th><th>Last run</th><th>Detail</th></tr></thead><tbody>${cols}</tbody></table>`
      : `<p class="muted-note">No collectors enabled yet. Turn one on in <a href="#settings" class="link-in">Settings</a> — the UniFi poller, Proxmox, or the active prober are good first choices.</p>`}
    ${d.dropped > 0 ? `<p class="muted-note warn-note">⚠ ${d.dropped.toLocaleString()} observation(s) were dropped under load — the passive sensor's SPAN feed is best-effort. If this keeps climbing, the host can't keep up with the mirror-port volume.</p>` : ""}
    <p class="muted-note" style="margin-top:14px">Tessera ${esc(d.version)} · build ${esc(d.build)}</p>`;
}

async function renderTrends() {
  const sec = $("trends-section");
  if (!sec) return;
  let d;
  try { d = await getJSON("/api/trends"); } catch { sec.classList.add("hidden"); return; }
  const growth = d.device_growth || [], avail = d.availability || [], subnets = d.subnets || [];
  // Only surface the panel once there's something to show.
  if (growth.length === 0 && avail.length === 0 && subnets.length === 0) { sec.classList.add("hidden"); return; }
  sec.classList.remove("hidden");
  $("trends-body").innerHTML = `<div class="charts">
    <div class="chart-card"><h3>Devices over time</h3>${sparkLine(growth, { color: "var(--ink)" })}</div>
    <div class="chart-card"><h3>Online devices</h3>${sparkLine(avail, { color: "var(--ink-2)" })}</div>
    <div class="chart-card"><h3>Subnet utilization</h3>${utilBars(subnets)}</div>
  </div>`;
}
// renderRailCounts puts each count next to the place it counts (design §8:
// a number appears next to what it counts, not on a summary card).
function renderRailCounts(s) {
  const n = (v) => (v ? Number(v).toLocaleString() : "");
  $("rc-hosts").textContent = n(s.hosts);
  $("rc-conflicts").textContent = n(s.open_conflicts);
  $("rc-services").textContent = n(s.services);
  $("rc-observations").textContent = n(s.observations);
}

async function openDrill(kind) {
  try {
    if (kind === "observations") {
      showView("observations");
    } else if (kind === "subnets") {
      renderSubnets(await getJSON("/api/subnets"));
    } else if (kind === "conflicts") {
      await openConflicts();
    } else if (kind === "services") {
      await openServices();
    } else {
      showView("devices");
      document.getElementById("hosts").scrollIntoView({ behavior: "smooth", block: "start" });
    }
  } catch (e) { toast(e.message); }
}

// ── observations page (server-side search/filter/paginate) ───────────────────
let obsState = { q: "", source: "", attr: "", offset: 0, total: 0 };
let obsTimer = null;

async function renderObservations(reset) {
  if (reset) {
    obsState.q = $("obs-q").value.trim();
    obsState.source = $("obs-source").value;
    obsState.attr = $("obs-attr").value;
    obsState.offset = 0;
    $("obs-body").innerHTML = "";
  }
  const p = new URLSearchParams({ limit: "200", offset: String(obsState.offset), q: obsState.q, source: obsState.source, attribute: obsState.attr });
  const page = await getJSON("/api/observations?" + p.toString());
  obsState.total = page.total;
  // Populate facet dropdowns on the first page (preserving the current choice).
  if (page.sources) fillFacet("obs-source", page.sources, obsState.source, "All sources");
  if (page.attributes) fillFacet("obs-attr", page.attributes, obsState.attr, "All attributes");
  const rows = (page.rows || []).map((o) =>
    `<tr><td class="mono">${fmtTime(o.observed_at)}</td><td class="src">${esc(o.source)}</td><td class="mono">${esc(o.subject)}</td><td>${esc(o.attribute)}</td><td>${esc(o.value)}</td><td class="conf">${o.confidence}</td></tr>`).join("");
  $("obs-body").insertAdjacentHTML("beforeend", rows);
  obsState.offset += (page.rows || []).length;
  $("obs-total").textContent = obsState.total;
  $("obs-shown").textContent = `showing ${obsState.offset} of ${obsState.total}`;
  $("obs-more").classList.toggle("hidden", obsState.offset >= obsState.total);
}

function fillFacet(id, values, selected, allLabel) {
  const el = $(id);
  el.innerHTML = `<option value="">${allLabel}</option>` + values.map((v) => `<option value="${esc(v)}" ${v === selected ? "selected" : ""}>${esc(v)}</option>`).join("");
}

function setupObservations() {
  $("obs-q").oninput = () => { clearTimeout(obsTimer); obsTimer = setTimeout(() => renderObservations(true), 250); };
  $("obs-source").onchange = () => renderObservations(true);
  $("obs-attr").onchange = () => renderObservations(true);
  $("obs-more").onclick = () => renderObservations(false);
}

// openServices lists discovered services grouped by friendly name (alphabetical),
// with unnamed numeric ports last. The API already returns them in that order.
async function openServices() {
  const rows = await getJSON("/api/services");
  let body;
  if (!rows.length) {
    body = `<p class="muted-note">No services discovered yet. The active prober populates these as it finds open TCP/UDP ports — set ports under Settings → Active prober, then rescan a host or subnet.</p>`;
  } else {
    let html = "", group = null;
    for (const r of rows) {
      const label = r.service || `Port ${r.port}`;
      if (label !== group) {
        group = label;
        html += `<h3 class="svc-group">${esc(label)}</h3>`;
      }
      html += `<div class="svc-row" data-id="${esc(r.stable_id || "")}">
        <span class="mono">${esc(r.proto)}/${r.port}</span>
        <span class="svc-host">${esc(r.host || "(unknown host)")}</span>
        ${r.banner ? `<span class="src">${esc(r.banner)}</span>` : ""}</div>`;
    }
    body = html;
  }
  $("detail-body").innerHTML = `<h2>Services <span class="badge">${rows.length}</span></h2>
    <p class="muted-note">Grouped by service, named services first (alphabetical), then bare ports by number.</p>${body}`;
  for (const row of $("detail-body").querySelectorAll(".svc-row[data-id]:not([data-id=''])")) {
    row.style.cursor = "pointer";
    row.onclick = () => openHost(row.dataset.id);
  }
  openPanel("detail");
}

function renderSubnets(rows) {
  const cols = ["CIDR", "VLAN", "Name", "Gateway", "Source"];
  if (me.can_edit) cols.push("");
  $("detail-body").innerHTML = `<h2>Subnets <span class="badge">${rows.length}</span></h2>
    <p class="muted-note">Click a subnet to see its address map and utilization.</p>
    ${me.can_edit ? `<div class="detail-actions"><button class="ghost" id="add-subnet-btn">+ Add subnet</button></div>` : ""}
    <table class="obs"><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((s) => `<tr class="subnet-row" data-id="${s.id}">
      <td class="mono">${esc(s.cidr)}</td><td>${s.vlan_id ?? "—"}</td><td>${esc(s.name || "—")}</td>
      <td class="mono">${esc(s.gateway || "—")}</td><td>${esc(s.source)}</td>
      ${me.can_edit ? `<td><button class="ghost rescan-subnet" data-id="${s.id}" data-cidr="${esc(s.cidr)}" title="Actively probe every address in this subnet">↻ Rescan</button></td>` : ""}
    </tr>`).join("")}</tbody></table>`;
  if ($("add-subnet-btn")) $("add-subnet-btn").onclick = openCreateSubnet;
  for (const tr of $("detail-body").querySelectorAll(".subnet-row")) {
    tr.style.cursor = "pointer";
    tr.onclick = (e) => { if (!e.target.closest(".rescan-subnet")) openSubnet(tr.dataset.id); };
  }
  for (const b of $("detail-body").querySelectorAll(".rescan-subnet")) {
    b.onclick = async () => {
      b.disabled = true; b.textContent = "Scanning…";
      try {
        const res = await post("/api/subnet/rescan", { subnet_id: Number(b.dataset.id) });
        toast(`Scanning ${b.dataset.cidr} — ${res.targets} hosts; results will appear shortly`);
        // Background scan: refresh the inventory once it has had time to land.
        setTimeout(refresh, 20000);
      } catch (e) { toast(e.message); b.disabled = false; b.textContent = "↻ Rescan"; }
    };
  }
  openPanel("detail");
}

// openSubnet shows a subnet's address map: every IP colored by state, with
// utilization and the next free address.
async function openSubnet(id) {
  const d = await getJSON("/api/subnet?id=" + encodeURIComponent(id));
  const sn = d.subnet;
  const title = (sn.name ? esc(sn.name) + " · " : "") + esc(sn.cidr);
  const cells = (d.addresses || []).map((a) =>
    `<span class="ipcell ${esc(a.state)}${a.dhcp === "reserved" ? " dhcp-res" : ""}" data-id="${esc(a.stable_id || "")}" title="${esc(a.ip)}${a.host ? " · " + esc(a.host) : ""} (${esc(a.state)}${a.dhcp ? " · DHCP " + esc(a.dhcp) : ""})"></span>`).join("");
  const map = d.full_map
    ? `<div class="ipgrid">${cells}</div>`
    : `<p class="muted-note">Range too large to map every address — showing the ${d.used} observed addresses.</p><div class="ipgrid">${cells}</div>`;
  const nextFree = d.next_free ? `<span class="mono">${esc(d.next_free)}</span>` : "—";

  $("detail-body").innerHTML = `
    <h2>${title}</h2>
    <dl class="kv">
      ${sn.vlan_id != null ? `<dt>VLAN</dt><dd>${sn.vlan_id}</dd>` : ""}
      ${sn.gateway ? `<dt>Gateway</dt><dd class="mono">${esc(sn.gateway)}</dd>` : ""}
      <dt>Utilization</dt><dd>${d.used} / ${d.total}${d.full_map ? ` (${d.utilization}%)` : ""}</dd>
      <dt>Free</dt><dd>${d.full_map ? d.free : "—"}</dd>
      <dt>Next free</dt><dd>${nextFree}</dd>
    </dl>
    ${d.full_map ? `<div class="util"><div class="util-fill" style="width:${d.utilization}%"></div></div>` : ""}
    <div class="ip-legend">
      <span><i class="ipcell active"></i> active</span>
      <span><i class="ipcell stale"></i> stale</span>
      <span><i class="ipcell reserved"></i> reserved</span>
      <span><i class="ipcell free"></i> free</span>
      <span><i class="ipcell active dhcp-res"></i> DHCP reservation</span>
    </div>
    <h3>Addresses</h3>${map}`;
  for (const c of $("detail-body").querySelectorAll(".ipcell[data-id]:not([data-id=''])")) {
    c.style.cursor = "pointer";
    c.onclick = () => openHost(c.dataset.id);
  }
  openPanel("detail");
}

// Topology graph state: collapsed nodes (by stable_id) + the pan/zoom transform.
const topoCollapsed = new Set();
let topoView = { tx: 0, ty: 0, scale: 1 };
let topoDrag = null;
let topoPanInit = false;
let topoSeeded = false; // collapse big subtrees once, on the first load
function topoApply() {
  const g = document.getElementById("topo-g");
  if (g) g.setAttribute("transform", `translate(${topoView.tx},${topoView.ty}) scale(${topoView.scale})`);
}
function initTopoPan() {
  if (topoPanInit) return;
  topoPanInit = true;
  document.addEventListener("mousemove", (e) => {
    if (!topoDrag) return;
    topoView.tx = topoDrag.tx + (e.clientX - topoDrag.x);
    topoView.ty = topoDrag.ty + (e.clientY - topoDrag.y);
    topoApply();
  });
  document.addEventListener("mouseup", () => { topoDrag = null; });
}

// renderTopology draws the network as an interactive SVG node-link graph: gateway
// → switches → APs → clients. Hierarchical layout, pan (drag), zoom (wheel),
// collapsible subtrees, click-to-open. preserveView keeps the current pan/zoom
// (used when toggling a node); a fresh load fits the graph to the canvas.
async function renderTopology(preserveView) {
  const d = await getJSON("/api/topology");
  const roots = d.roots || [], unplaced = d.unplaced || [];
  if (!roots.length) {
    $("topology-body").innerHTML = `<h2>Network topology</h2><p class="muted-note">No topology yet — connect the UniFi controller (uplink + switch-port data builds the map).</p>`;
    return;
  }

  // First load: collapse switches/APs that fan out to many clients so the default
  // view is the readable gateway → switch backbone, not a 100-wide wall of leaves.
  if (!topoSeeded) {
    const seed = (n, depth) => {
      if (depth >= 1 && n.stable_id && (n.children || []).length > 6) topoCollapsed.add(n.stable_id);
      (n.children || []).forEach((k) => seed(k, depth + 1));
    };
    roots.forEach((r) => seed(r, 0));
    topoSeeded = true;
  }

  const NODE_W = 172, NODE_H = 48, H_GAP = 26, V_GAP = 86, ROOT_GAP = 64;
  let cursorX = 0;
  const edges = [];
  const layout = (n, depth, parent) => {
    n._y = depth * (NODE_H + V_GAP);
    if (parent) edges.push({ from: parent, to: n });
    n._hasKids = (n.children || []).length > 0;
    n._collapsed = topoCollapsed.has(n.stable_id);
    const kids = n._collapsed ? [] : (n.children || []);
    if (!kids.length) {
      n._x = cursorX;
      cursorX += NODE_W + H_GAP;
    } else {
      kids.forEach((k) => layout(k, depth + 1, n));
      n._x = (kids[0]._x + kids[kids.length - 1]._x) / 2;
    }
  };
  roots.forEach((r, i) => { if (i) cursorX += ROOT_GAP; layout(r, 0, null); });

  const nodes = [];
  const collect = (n) => { nodes.push(n); if (!n._collapsed) (n.children || []).forEach(collect); };
  roots.forEach(collect);
  const maxX = Math.max(...nodes.map((n) => n._x)) + NODE_W;
  const maxY = Math.max(...nodes.map((n) => n._y)) + NODE_H;

  const edgeSVG = edges.map((e) => {
    const x1 = e.from._x + NODE_W / 2, y1 = e.from._y + NODE_H;
    const x2 = e.to._x + NODE_W / 2, y2 = e.to._y;
    const my = (y1 + y2) / 2;
    const lbl = [e.to.port ? "port " + e.to.port : "", e.to.speed || ""].filter(Boolean).join(" · ");
    return `<path class="topo-edge" d="M${x1},${y1} C${x1},${my} ${x2},${my} ${x2},${y2}"/>` +
      (lbl ? `<text class="topo-elabel" x="${x2 + 6}" y="${y2 - 6}">${esc(lbl)}</text>` : "");
  }).join("");

  const nodeSVG = nodes.map((n) => {
    const tog = n._hasKids ? `<button class="tnode-tog" data-tid="${esc(n.stable_id)}" title="${n._collapsed ? "Expand" : "Collapse"}">${n._collapsed ? "+" : "–"}</button>` : "";
    return `<foreignObject x="${n._x}" y="${n._y}" width="${NODE_W}" height="${NODE_H}">
      <div class="tnode" data-id="${esc(n.stable_id)}" xmlns="http://www.w3.org/1999/xhtml">
        <span class="dev-icon" style="${iconStyle(n.icon_url, "var(--ink)")}"></span>
        <span class="tnode-text"><span class="tnode-name">${esc(n.name)}</span>${n.sub ? `<span class="tnode-sub">${esc(n.sub)}</span>` : ""}</span>
        ${tog}
      </div></foreignObject>`;
  }).join("");

  $("topology-body").innerHTML = `<h2>Network topology</h2>
    <div class="topo-toolbar">
      <button class="ghost topo-zbtn" id="topo-zout" title="Zoom out">−</button>
      <button class="ghost topo-zbtn" id="topo-zin" title="Zoom in">+</button>
      <button class="ghost" id="topo-fit" title="Fit the whole map in view">Fit</button>
      <span class="muted-note">Drag to pan · scroll or +/− to zoom · click a device to open · the ± on a node expands/collapses its branch</span>
    </div>
    <div class="topo-canvas" id="topo-canvas"><svg id="topo-svg"><g id="topo-g"><g class="topo-edges">${edgeSVG}</g>${nodeSVG}</g></svg></div>
    ${unplaced.length ? `<details class="topo-unplaced"><summary>Unplaced devices <span class="badge">${unplaced.length}</span></summary>${unplaced.map((u) => `<div class="topo-row" data-id="${esc(u.stable_id)}"><span class="dev-icon" style="${iconStyle(u.icon_url, "var(--ink)")}"></span>${esc(u.name)}${u.sub ? ` <span class="topo-sub">${esc(u.sub)}</span>` : ""}</div>`).join("")}</details>` : ""}`;

  initTopoPan();
  const canvas = $("topo-canvas"), svg = $("topo-svg");
  const clampZ = (s) => Math.max(0.25, Math.min(3, s));
  // Fit: the whole map in view (overview, can be small for a big tree).
  const fitAll = () => {
    const cw = canvas.clientWidth || 800, ch = canvas.clientHeight || 500;
    let s = clampZ(Math.min((cw - 48) / maxX, (ch - 48) / maxY, 1.3));
    if (!isFinite(s) || s <= 0) s = 1;
    topoView = { scale: s, tx: Math.max(24, (cw - maxX * s) / 2), ty: 24 };
    topoApply();
  };
  // Default: readable node size. Show everything only if it fits comfortably;
  // otherwise keep nodes legible and let the user pan a wide tree.
  const defaultView = () => {
    const cw = canvas.clientWidth || 800, ch = canvas.clientHeight || 500;
    const fitS = Math.min((cw - 48) / maxX, (ch - 48) / maxY, 1.3);
    const s = clampZ(fitS >= 0.85 ? fitS : 0.95);
    topoView = { scale: s, tx: maxX * s <= cw ? (cw - maxX * s) / 2 : 24, ty: 24 };
    topoApply();
  };
  const zoomBy = (f) => {
    const cw = canvas.clientWidth, ch = canvas.clientHeight, cx = cw / 2, cy = ch / 2;
    const ns = clampZ(topoView.scale * f), k = ns / topoView.scale;
    topoView = { scale: ns, tx: cx - (cx - topoView.tx) * k, ty: cy - (cy - topoView.ty) * k };
    topoApply();
  };
  if (preserveView) topoApply(); else defaultView();
  $("topo-fit").onclick = fitAll;
  $("topo-zin").onclick = () => zoomBy(1.25);
  $("topo-zout").onclick = () => zoomBy(0.8);
  svg.onmousedown = (e) => { if (!e.target.closest(".tnode")) topoDrag = { x: e.clientX, y: e.clientY, tx: topoView.tx, ty: topoView.ty }; };
  canvas.onwheel = (e) => {
    e.preventDefault();
    const f = e.deltaY < 0 ? 1.12 : 0.89;
    const r = canvas.getBoundingClientRect(), mx = e.clientX - r.left, my = e.clientY - r.top;
    const ns = clampZ(topoView.scale * f), k = ns / topoView.scale;
    topoView = { scale: ns, tx: mx - (mx - topoView.tx) * k, ty: my - (my - topoView.ty) * k };
    topoApply();
  };
  for (const el of canvas.querySelectorAll(".tnode[data-id]:not([data-id=''])")) {
    el.onclick = (e) => { if (!e.target.closest(".tnode-tog")) openHost(el.dataset.id); };
  }
  for (const b of canvas.querySelectorAll(".tnode-tog")) {
    b.onclick = (e) => {
      e.stopPropagation();
      const id = b.dataset.tid;
      topoCollapsed.has(id) ? topoCollapsed.delete(id) : topoCollapsed.add(id);
      renderTopology(true);
    };
  }
  for (const row of $("topology-body").querySelectorAll(".topo-unplaced .topo-row[data-id]:not([data-id=''])")) {
    row.style.cursor = "pointer";
    row.onclick = () => openHost(row.dataset.id);
  }
}

// renderSecurity renders the exposed-services / posture findings (full page),
// grouped by severity. Each finding links to its host; an operator or admin
// can accept one with a reason, which moves it to Accepted findings (U5) and
// stops it firing alerts.
async function renderSecurity() {
  const d = await getJSON("/api/security");
  const findings = d.findings || [];
  const suppressed = d.suppressed || [];
  const isAdmin = me && me.can_edit;
  const counts = `<div class="sec-counts">
    <span class="sev-pill high">${d.high} high</span>
    <span class="sev-pill medium">${d.medium} medium</span>
    <span class="sev-pill low">${d.low} low</span></div>`;
  const row = (f, i) => `
    <div class="sec-row" data-id="${esc(f.stable_id)}" data-proto="${esc(f.proto || "")}" data-port="${f.port || 0}">
      <span class="sev-pill ${esc(f.severity)}">${esc(f.severity)}</span>
      <div class="sec-main">
        <div><b>${esc(f.title)}</b>${f.port ? ` <span class="mono">${esc(f.proto)}/${f.port}</span>` : ""}</div>
        <div class="sec-detail">${esc(f.detail)}</div>
      </div>
      <div class="sec-host">
        <div><span class="topo-name">${esc(f.host)}</span>${f.ip ? ` <span class="mono">${esc(f.ip)}</span>` : ""}</div>
        ${isAdmin ? `<div class="sec-actions"><button type="button" class="button sec-accept" data-idx="${i}" aria-expanded="false" aria-label="Accept ${esc(f.title)} on ${esc(f.host)}">Accept</button></div>` : ""}
      </div>
    </div>`;
  const body = findings.length
    ? findings.map(row).join("")
    : `<p class="muted-note">No open findings. Findings come from the ports the active prober finds open; choose the ports under Settings, Active prober, and rescan.</p>`;
  const accepted = suppressed.length
    ? `<p class="note">${suppressed.length === 1 ? "1 finding is" : `${suppressed.length} findings are`} accepted and not counted here. <a href="#accepted">See accepted findings</a></p>`
    : "";
  $("security-body").innerHTML = `<h2>Security posture <span class="badge">${findings.length}</span></h2>
    <p class="muted-note">Reachable services worth reviewing — plaintext, remote-access, exposed databases, file sharing. These are things to confirm are intentional, not confirmed vulnerabilities. Accept one that is intentional, with a reason, and it stops counting.</p>
    ${counts}${body}${accepted}`;
  for (const r of $("security-body").querySelectorAll(".sec-row[data-id]:not([data-id=''])")) {
    r.style.cursor = "pointer";
    r.onclick = (e) => { if (!e.target.closest("button, form")) openHost(r.dataset.id); };
  }
  for (const b of $("security-body").querySelectorAll(".sec-accept")) {
    b.onclick = () => {
      const r = b.closest(".sec-row");
      const open = r.nextElementSibling && r.nextElementSibling.matches(".accept-form");
      if (open) { r.nextElementSibling.remove(); b.setAttribute("aria-expanded", "false"); return; }
      const f = findings[Number(b.dataset.idx)];
      r.insertAdjacentHTML("afterend", KO.acceptFormHTML(b.dataset.idx, `${f.title} on ${f.host}`));
      const form = r.nextElementSibling;
      b.setAttribute("aria-expanded", "true");
      form.querySelector('[name="note"]').focus();
      form.querySelector("[data-cancel]").onclick = () => { form.remove(); b.setAttribute("aria-expanded", "false"); b.focus(); };
      form.onsubmit = (ev) => {
        ev.preventDefault();
        const note = form.querySelector('[name="note"]').value.trim();
        const err = form.querySelector(".ko-error");
        if (!note) { err.textContent = "Give a reason, so the next person knows why this is intentional."; form.querySelector('[name="note"]').focus(); return; }
        const req = { stable_id: f.stable_id, proto: f.proto || "", port: f.port || 0, note };
        const days = Number(form.querySelector('[name="ends"]').value);
        if (days > 0) req.expires_in_days = days;
        mutate(async () => {
          try { await post("/api/security/suppress", req); }
          catch (e) { err.textContent = `Not accepted: ${e.message}.`; return; }
          toast(`Accepted ${f.title} on ${f.host}. It is listed under Accepted findings.`);
          await renderSecurity();
          // The row is gone; land on the line that says where it went.
          const next = $("security-body").querySelector('a[href="#accepted"]') || $("security-body").querySelector("h2");
          if (next) { if (!next.matches("a")) next.tabIndex = -1; next.focus(); }
          refreshKeepOutCounts();
        });
      };
    };
  }
}

// renderPortmap draws each switch as a faceplate: a row of numbered port cells,
// occupied ones labeled with the connected device + speed (click → host).
async function renderPortmap() {
  const d = await getJSON("/api/portmap");
  const switches = d.switches || [];
  const faceplate = (sw) => {
    const cells = sw.ports.map((p) => {
      const occ = p.device ? "occ" : "free";
      const title = p.device ? `${p.device}${p.speed ? " · " + p.speed : ""}${p.vlan != null ? " · VLAN " + p.vlan : ""}` : "empty";
      return `<div class="port ${occ}" data-id="${esc(p.stable_id || "")}" title="Port ${p.port} — ${esc(title)}">
        <span class="port-num">${p.port}</span>${p.device ? `<span class="port-dev">${esc(p.device)}</span>` : ""}</div>`;
    }).join("");
    return `<div class="faceplate">
      <div class="faceplate-head"><span class="dev-icon" style="${iconStyle(sw.icon_url, "var(--ink)")}"></span>
        <b>${esc(sw.name)}</b>${sw.model ? ` <span class="topo-sub">${esc(sw.model)}</span>` : ""}
        <span class="topo-link">${sw.used}/${sw.total} ports</span></div>
      <div class="ports">${cells}</div></div>`;
  };
  const body = switches.length ? switches.map(faceplate).join("")
    : `<p class="muted-note">No switch port data yet — connect the UniFi controller (uplinks + switch-port assignments build this).</p>`;
  $("ports-body").innerHTML = `<h2>Switch ports</h2>
    <p class="muted-note">Patch-panel view — each switch's ports and what's connected, from UniFi topology. Click an occupied port to open the device.</p>${body}`;
  for (const c of $("ports-body").querySelectorAll(".port.occ[data-id]:not([data-id=''])")) {
    c.style.cursor = "pointer";
    c.onclick = () => openHost(c.dataset.id);
  }
}

function renderDrill(title, cols, rows) {
  $("detail-body").innerHTML = `<h2>${esc(title)} <span class="badge">${rows.length}</span></h2>
    <table class="obs"><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr></thead>
    <tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td class="${i === cols.length - 1 ? "conf" : i === 2 || i === 0 ? "mono" : ""}">${esc(c)}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  openPanel("detail");
}
const expectedPill = (v) => v ? `<span class="pill yes">expected</span>` : `<span class="pill no">new</span>`;

// iconStyle builds the mask + fill style for a device icon, painted in the
// caller's theme color. (1.x painted vendor logos in their brand colors, tuned
// for a dark ground; several were invisible on the light theme, and a hue per
// brand competes with the family glazes 2.0 uses for color.)
const iconStyle = (url, fill) => `--i:url('${esc(url)}');background-color:${fill}`;

// exclMark shows that an exclusion applies to a device, in the words every
// screen uses (keepout.js). The reason is the operator's own words, so it goes
// in the tooltip and the ledger.
const KO = window.TesseraKeepOut;
// Every exclusion that applies, widest first (falls back to the single mark
// from an older server).
function exclList(h) {
  if (!h) return [];
  if (h.exclusions && h.exclusions.length) return h.exclusions;
  return h.exclusion ? [h.exclusion] : [];
}
function exclMark(h) {
  const list = exclList(h);
  if (!list.length) return "";
  return ` <span class="pill excl" title="${esc(KO.markWhy(list))}">${esc(KO.markText(list))}</span>`;
}

// Inventory sort state (client-side; null key = server order until a header is clicked).
let hostsData = [];
let hostSort = { key: null, dir: 1 };
let hostQuery = "";
let tagFilter = ""; // exact-tag inventory filter (set by clicking a tag chip)

// tagColor derives a stable, legible-on-dark color from a tag name.
function tagColor(tag) {
  let h = 0;
  for (let i = 0; i < tag.length; i++) h = (h * 31 + tag.charCodeAt(i)) >>> 0;
  return `hsl(${h % 360} 55% 62%)`;
}
const tagChips = (tags, clickable) => (tags || []).map((t) =>
  `<span class="tag-chip${clickable ? " click" : ""}" data-tag="${esc(t)}" style="--tc:${tagColor(t)}">${esc(t)}</span>`).join("");

// sortKeyFns map each sortable column to a comparable value for a host row.
const sortKeyFns = {
  name: (h) => (h.display_name || "").toLowerCase(),
  device: (h) => (h.model || h.device_class || "").toLowerCase(),
  conf: (h) => ((h.device_class || h.os_guess) ? h.confidence : 0) || 0,
  status: (h) => (h.online ? 0 : 1), // online first
  addr: (h) => ipSortKey(h.primary_ip || (h.ips || [])[0]),
  vendor: (h) => (h.vendor || "").toLowerCase(),
  expected: (h) => (h.is_expected ? 1 : 0),
  seen: (h) => Date.parse(h.last_seen) || 0,
};

// ipSortKey returns a string that sorts IPv4 addresses correctly (octets
// zero-padded); non-IPv4 (or missing) fall back to a plain string so the
// comparator stays type-consistent.
function ipSortKey(ip) {
  if (!ip) return "";
  const p = ip.split(".");
  if (p.length === 4 && p.every((o) => /^\d+$/.test(o))) return p.map((o) => o.padStart(3, "0")).join(".");
  return ip;
}

// osLabel composes the OS name and its release for display. They are stored and
// contested separately (a service type says "macOS"; only a direct probe says
// "26.6"), so every reader joins them here rather than each doing it its own way.
function osLabel(h) {
  if (!h.os_guess) return "";
  return h.os_version ? h.os_guess + " " + h.os_version : h.os_guess;
}

// hostMatches tests a host against the free-text inventory search (name, IPs,
// MACs, vendor, model, device class, OS).
function hostMatches(h, q) {
  if (!q) return true;
  const hay = [h.display_name, h.vendor, h.model, h.device_class, osLabel(h),
    (h.ips || []).join(" "), (h.macs || []).join(" "), (h.tags || []).join(" "),
    // Network location: "10.0.20.0/24", "10.0.20." and "vlan 20" all find the host.
    (h.subnets || []).join(" "), (h.vlans || []).map((v) => "vlan" + v + " vlan " + v).join(" ")].join(" ").toLowerCase();
  return q.split(/\s+/).every((term) => hay.includes(term));
}

// statusPill renders reachability as an unmissable badge rather than a 6px dot.
const statusPill = (online) => online
  ? `<span class="st-pill on" title="Online — has an active address">● Online</span>`
  : `<span class="st-pill off" title="Offline — no active address (last seen shown at right)">○ Offline</span>`;

// primaryIPCell shows only the address the device is reachable at now. Older
// addresses stay out of the table (they're the device's history, listed in its
// detail) — a "+N" chip hints they exist without cluttering the row.
function primaryIPCell(h) {
  const ips = h.ips || [];
  const primary = h.primary_ip || ips[0];
  if (!primary) return "—";
  const extra = Math.max(0, ips.length - 1);
  return esc(primary) + (extra ? ` <span class="ip-more" title="${extra} earlier address${extra === 1 ? "" : "es"} — open the device to see its address history">+${extra}</span>` : "");
}

// "all" | "online" | "offline" — a first-class filter, since "what's actually up
// right now?" is the most common question asked of an inventory.
let onlineFilter = "all";

// Subnet/VLAN scope: "" = everywhere, otherwise a CIDR the host holds an address
// in — "show me everything on 10.0.20.0/24".
let subnetFilter = "";

// subnetOptions lists the subnets present in the inventory with host counts,
// labeled with their VLAN when one is known.
function subnetOptions() {
  const byCIDR = new Map();
  for (const h of hostsData) {
    for (const cidr of h.subnets || []) {
      const e = byCIDR.get(cidr) || { cidr, count: 0, vlan: (h.vlans || [])[0] };
      e.count++;
      if (e.vlan == null) e.vlan = (h.vlans || [])[0];
      byCIDR.set(cidr, e);
    }
  }
  return [...byCIDR.values()].sort((a, b) => ipSortKey(a.cidr) < ipSortKey(b.cidr) ? -1 : 1);
}

let lastFilterSig = "";
function renderHosts(hosts) {
  if (hosts) hostsData = hosts;
  // Changing the filter changes which rows you can see — drop any selection so a
  // bulk action can't hit invisible, no-longer-shown devices.
  const filterSig = tagFilter + "\x1f" + hostQuery + "\x1f" + onlineFilter + "\x1f" + subnetFilter;
  if (filterSig !== lastFilterSig) { selectedHosts.clear(); lastFilterSig = filterSig; }
  let rows = hostsData;
  if (tagFilter) rows = rows.filter((h) => (h.tags || []).includes(tagFilter));
  if (subnetFilter) rows = rows.filter((h) => (h.subnets || []).includes(subnetFilter));
  if (onlineFilter !== "all") rows = rows.filter((h) => (onlineFilter === "online" ? h.online : !h.online));
  if (hostQuery) rows = rows.filter((h) => hostMatches(h, hostQuery));
  if (hostSort.key && sortKeyFns[hostSort.key]) {
    const f = sortKeyFns[hostSort.key], d = hostSort.dir;
    rows = [...rows].sort((a, b) => {
      const av = f(a), bv = f(b);
      return av < bv ? -d : av > bv ? d : 0;
    });
  }
  const isAdmin = me && me.can_edit;
  const visibleIDs = rows.map((h) => h.stable_id);
  $("hosts-body").innerHTML = rows.length ? rows.map((h) => `
    <tr data-id="${esc(h.stable_id)}">
      <td class="sel-col">${isAdmin ? `<input type="checkbox" class="row-sel" data-id="${esc(h.stable_id)}" ${selectedHosts.has(h.stable_id) ? "checked" : ""}>` : ""}</td>
      <td>${statusPill(h.online)}</td>
      <td><span class="dev-icon" style="${iconStyle(h.icon_url, "var(--ink)")}"></span>${esc(h.display_name || "(unnamed)")}${exclMark(h)}${(h.tags || []).length ? `<div class="tags">${tagChips(h.tags, true)}</div>` : ""}</td>
      <td>${esc(h.model || h.device_class || "—")}</td>
      <td class="mono">${primaryIPCell(h)}</td>
      <td>${esc(h.vendor || "")}</td>
      <td>${expectedPill(h.is_expected)}</td>
      <td>${fmtTime(h.last_seen)}</td>
    </tr>`).join("")
    : `<tr><td colspan="8" class="muted-note" style="padding:18px;text-align:center">${hostsData.length ? "No devices match the current filter." : (me.is_admin ? `No devices discovered yet. Enable a collector in <a href="#settings" class="link-in">Settings</a> — the UniFi poller or Proxmox pull inventory instantly; the active prober sweeps a subnet you scope.` : "No devices discovered yet — once a collector sees traffic, devices land here.")}</td></tr>`;
  for (const tr of $("hosts-body").querySelectorAll("tr")) {
    tr.onclick = (e) => { if (!e.target.closest(".tag-chip") && !e.target.closest(".row-sel")) openHost(tr.dataset.id); };
  }
  for (const chip of $("hosts-body").querySelectorAll(".tag-chip.click")) {
    chip.onclick = () => { tagFilter = chip.dataset.tag; renderHosts(); renderTagFilterBar(); };
  }
  // Multi-select (admin): row checkboxes + select-all over the visible rows.
  if ($("sel-th")) $("sel-th").innerHTML = isAdmin ? `<input type="checkbox" id="sel-all" title="Select all shown">` : "";
  for (const cb of $("hosts-body").querySelectorAll(".row-sel")) {
    cb.onclick = (e) => { e.stopPropagation(); cb.checked ? selectedHosts.add(cb.dataset.id) : selectedHosts.delete(cb.dataset.id); renderBulkBar(); syncSelectAll(visibleIDs); };
  }
  if ($("sel-all")) {
    syncSelectAll(visibleIDs);
    $("sel-all").onclick = () => {
      const on = $("sel-all").checked;
      for (const id of visibleIDs) on ? selectedHosts.add(id) : selectedHosts.delete(id);
      for (const cb of $("hosts-body").querySelectorAll(".row-sel")) cb.checked = on;
      renderBulkBar();
    };
  }
  renderBulkBar();
  for (const th of document.querySelectorAll("#hosts thead th[data-sort]")) {
    th.setAttribute("aria-sort", th.dataset.sort === hostSort.key ? (hostSort.dir === 1 ? "ascending" : "descending") : "none");
  }
  renderTagFilterBar();
}

// ── bulk selection / actions (admin) ─────────────────────────────────────────
const selectedHosts = new Set();

function syncSelectAll(visibleIDs) {
  const all = $("sel-all");
  if (!all) return;
  const shown = visibleIDs.filter((id) => selectedHosts.has(id)).length;
  all.checked = visibleIDs.length > 0 && shown === visibleIDs.length;
  all.indeterminate = shown > 0 && shown < visibleIDs.length;
}

function renderBulkBar() {
  const bar = $("bulk-bar");
  if (!bar) return;
  const n = selectedHosts.size;
  if (n === 0) { bar.classList.add("hidden"); bar.innerHTML = ""; return; }
  bar.classList.remove("hidden");
  bar.innerHTML = `<span class="bulk-count"><b>${n}</b> selected</span>
    <button class="ghost" data-bulk="expected">✓ Expected</button>
    <button class="ghost" data-bulk="ignored">⊘ Ignore</button>
    <button class="ghost" data-bulk="new">↩ New</button>
    <button class="ghost" data-bulk="add_tags">+ Tag…</button>
    ${me.is_admin ? `<button class="ghost danger" data-bulk="forget">⌫ Forget</button>` : ""}
    <button class="ghost bulk-clear" id="bulk-clear">Clear</button>`;
  for (const b of bar.querySelectorAll("[data-bulk]")) b.onclick = () => bulkAction(b.dataset.bulk);
  $("bulk-clear").onclick = () => { selectedHosts.clear(); renderHosts(); };
}

async function bulkAction(action) {
  const ids = [...selectedHosts];
  if (!ids.length) return;
  const body = { stable_ids: ids, action };
  if (action === "add_tags") {
    const tags = prompt(`Add tags to ${ids.length} device(s) (comma-separated):`);
    if (tags === null) return;
    body.tags = splitList(tags);
    if (!body.tags.length) return;
  }
  if (action === "forget" && !confirm(`Forget ${ids.length} device(s)?\n\nThis permanently deletes their stored history and annotations. Devices still on the network are rediscovered as new on the next scan.`)) return;
  await mutate(async () => {
    try {
      const r = await post("/api/hosts/bulk", body);
      toast(`${action === "forget" ? "Forgot" : "Updated"} ${r.affected} device(s)`);
      selectedHosts.clear();
      refresh();
    } catch (e) { toast(e.message); }
  });
}

// renderTagFilterBar shows the active tag filter (with a clear button) + saved views.
function renderTagFilterBar() {
  const bar = $("inv-filterbar");
  if (!bar) return;
  const pill = tagFilter ? `<span class="tag-chip" style="--tc:${tagColor(tagFilter)}">tag: ${esc(tagFilter)} <a class="clear" id="clear-tag">✕</a></span>` : "";
  const views = savedViews();
  const opts = `<option value="">Saved views…</option>` + views.map((v, i) => `<option value="${i}">${esc(v.name)}</option>`).join("");
  // Reachability filter with live counts — "what's up right now?" is the question
  // an inventory gets asked most.
  const onCount = hostsData.filter((h) => h.online).length;
  const offCount = hostsData.length - onCount;
  const segBtn = (k, label) => `<button class="seg ${onlineFilter === k ? "on" : ""}" data-online="${k}">${label}</button>`;
  const seg = `<span class="seg-group">${segBtn("all", `All <b>${hostsData.length}</b>`)}${segBtn("online", `● Online <b>${onCount}</b>`)}${segBtn("offline", `○ Offline <b>${offCount}</b>`)}</span>`;
  // Network scope — "show me everything on 10.0.20.0/24".
  const subs = subnetOptions();
  const subSel = subs.length
    ? `<select id="subnet-filter" class="view-select" title="Show only devices with an address in this subnet">
        <option value="">All subnets</option>
        ${subs.map((s) => `<option value="${esc(s.cidr)}" ${subnetFilter === s.cidr ? "selected" : ""}>${esc(s.cidr)}${s.vlan != null ? ` · VLAN ${s.vlan}` : ""} (${s.count})</option>`).join("")}
       </select>`
    : "";
  bar.innerHTML = `${seg}${subSel}${pill}<span class="grow"></span>
    <select id="view-select" class="view-select" title="Saved views are stored in this browser only">${opts}</select>
    <button class="ghost" id="view-save" title="Saves to this browser only">Save view</button>${views.length ? `<button class="ghost" id="view-del">Delete</button>` : ""}`;
  for (const b of bar.querySelectorAll("[data-online]")) {
    b.onclick = () => { onlineFilter = b.dataset.online; renderHosts(); renderTagFilterBar(); };
  }
  if ($("subnet-filter")) $("subnet-filter").onchange = (e) => { subnetFilter = e.target.value; renderHosts(); renderTagFilterBar(); };
  if ($("clear-tag")) $("clear-tag").onclick = () => { tagFilter = ""; renderHosts(); };
  $("view-select").onchange = (e) => { if (e.target.value !== "") applyView(views[+e.target.value]); };
  $("view-save").onclick = saveCurrentView;
  if ($("view-del")) $("view-del").onclick = () => { const s = $("view-select"); if (s.value !== "") deleteView(+s.value); };
}

// ── saved views (per-browser) ────────────────────────────────────────────────
function savedViews() { try { return JSON.parse(localStorage.getItem("tessera.views") || "[]"); } catch { return []; } }
function setViews(v) { localStorage.setItem("tessera.views", JSON.stringify(v)); }
function saveCurrentView() {
  const name = prompt("Save current filter as view — name:");
  if (!name) return;
  const v = savedViews();
  v.push({ name: name.trim(), q: hostQuery, tag: tagFilter, online: onlineFilter, subnet: subnetFilter, sortKey: hostSort.key, sortDir: hostSort.dir });
  setViews(v); renderTagFilterBar(); toast("View saved");
}
function applyView(v) {
  hostQuery = v.q || ""; tagFilter = v.tag || ""; onlineFilter = v.online || "all"; subnetFilter = v.subnet || "";
  hostSort = { key: v.sortKey || null, dir: v.sortDir || 1 };
  if ($("host-search")) $("host-search").value = hostQuery;
  renderHosts(); renderTagFilterBar();
}
function deleteView(i) { const v = savedViews(); v.splice(i, 1); setViews(v); renderTagFilterBar(); }

// setupSortHeaders wires the inventory headers once: click toggles direction on
// the active column, or switches to a new column (ascending first).
function setupSortHeaders() {
  for (const th of document.querySelectorAll("#hosts thead th[data-sort]")) {
    th.onclick = () => {
      const k = th.dataset.sort;
      if (hostSort.key === k) hostSort.dir = -hostSort.dir;
      else hostSort = { key: k, dir: 1 };
      renderHosts();
    };
  }
  const search = $("host-search");
  if (search) search.oninput = () => { hostQuery = search.value.trim().toLowerCase(); renderHosts(); };
}
// Device review workflow: every host is New (unreviewed), Expected (known), or
// Ignored (suppressed). Conflicts is a cross-cutting tab that opens the conflict
// page. Tiles move between categories via the per-tile actions (which annotate
// is_expected / ignored).
let deviceTab = "new";
const deviceStatus = (h) => h.ignored ? "ignored" : (h.is_expected ? "expected" : "new");
const DEVICE_HINTS = {
  new: "Discovered but not yet reviewed. Mark known devices Expected, or Ignore ones you don't care about.",
  expected: "Reviewed and known. These are your baseline.",
  ignored: "Suppressed from the review queue (guests, transient, or noise).",
};

function renderDevices(hosts, openCount) {
  hostsData = hosts || hostsData;
  const groups = { new: [], expected: [], ignored: [] };
  for (const h of hostsData) groups[deviceStatus(h)].push(h);

  const tab = (key, label, n) => `<button class="tab ${deviceTab === key ? "active" : ""}" data-tab="${key}">${label} <span class="badge">${n}</span></button>`;
  $("device-tabs").innerHTML =
    tab("new", "New / Unexpected", groups.new.length) +
    tab("expected", "Expected", groups.expected.length) +
    tab("ignored", "Ignored", groups.ignored.length) +
    `<button class="tab" data-tab="conflicts">Conflicts <span class="badge">${openCount ?? ""}</span></button>`;
  for (const b of $("device-tabs").querySelectorAll(".tab")) {
    b.onclick = () => {
      if (b.dataset.tab === "conflicts") { openConflicts(); return; }
      deviceTab = b.dataset.tab; renderDevices();
    };
  }

  if (me.can_edit && $("device-tabs") && !$("add-device-btn")) {
    const b = document.createElement("button");
    b.id = "add-device-btn"; b.className = "ghost add-btn"; b.textContent = "+ Add device";
    b.onclick = openCreateHost;
    $("device-tabs").appendChild(b);
  }
  $("device-hint").textContent = DEVICE_HINTS[deviceTab];
  const list = groups[deviceTab] || [];
  const admin = me.can_edit;
  // Per-category quick actions (move the tile to another category).
  const actions = (h) => {
    if (!admin) return "";
    const titles = { expected: "Mark reviewed — keep and track it", ignored: "Hide from review — keeps history", new: "Move back to unreviewed" };
    const b = (act, label) => `<button class="ghost dev-act" data-act="${act}" data-id="${esc(h.stable_id)}" title="${titles[act]}">${label}</button>`;
    const fgt = `<button class="ghost dev-forget danger" data-id="${esc(h.stable_id)}" data-name="${esc(h.display_name || "")}" title="Delete all stored history (rediscovered as new if it returns)">⌫ Forget</button>`;
    let acts;
    if (deviceTab === "new") acts = b("expected", "✓ Expected") + b("ignored", "⊘ Ignore");
    else if (deviceTab === "expected") acts = b("ignored", "⊘ Ignore") + b("new", "↩ New");
    else acts = b("expected", "✓ Expected") + b("new", "↩ New"); // ignored
    return `<div class="card-actions">${acts}${fgt}</div>`;
  };
  $("device-list").innerHTML = list.length ? list.map((h) => `
    <div class="card" data-id="${esc(h.stable_id)}">
      <div class="name"><span class="dev-icon" style="${iconStyle(h.icon_url, "var(--ink)")}"></span>${esc(h.display_name || "(unnamed)")}${exclMark(h)}</div>
      <div class="meta mono">${(h.ips || []).map(esc).join(", ") || (h.macs || []).map(esc).join(", ")}</div>
      <div class="meta">${esc(h.model || h.device_class || "unclassified")} · first seen ${fmtTime(h.first_seen)}</div>
      ${actions(h)}
    </div>`).join("") : `<p class="muted-note">Nothing here.</p>`;

  for (const c of $("device-list").querySelectorAll(".card")) {
    c.onclick = (e) => { if (!e.target.closest("button")) openHost(c.dataset.id); };
  }
  for (const b of $("device-list").querySelectorAll(".dev-act")) {
    b.onclick = async () => {
      const body = { stable_id: b.dataset.id };
      const act = b.dataset.act;
      body.is_expected = act === "expected";
      body.ignored = act === "ignored";
      b.disabled = true;
      try { await post("/api/host/annotate", body); toast("Moved to " + act); refresh(); }
      catch (e) { toast(e.message); b.disabled = false; }
    };
  }
  for (const b of $("device-list").querySelectorAll(".dev-forget")) {
    b.onclick = () => forgetDevice(b.dataset.id, b.dataset.name);
  }
}

// forgetDevice permanently deletes a device's stored history + annotations so it
// can be rediscovered fresh. Destructive → always confirmed.
async function forgetDevice(stableId, name) {
  if (!confirm(`Forget “${name || stableId}”?\n\nThis permanently deletes all stored history and annotations for this device. If it's still on the network, it will be rediscovered as a new device on the next scan.`)) return;
  await mutate(async () => {
    try {
      const r = await post("/api/host/forget", { stable_id: stableId });
      closePanels();
      toast(`Forgotten — ${r.observations_removed} records removed`);
      // Whatever opened the device may be the device itself, about to go:
      // put focus on the screen's heading rather than leave it on the page.
      const heading = currentView === "network" ? $("net-title") : document.querySelector(`#view-${currentView} h1`);
      if (heading) { heading.setAttribute("tabindex", "-1"); heading.focus(); }
      refresh();
    } catch (e) { toast(e.message); }
  });
}

// openCreateHost documents a device by hand (offline gear / planned kit). MAC required.
function openCreateHost() {
  $("detail-body").innerHTML = `
    <h2>Add device</h2>
    <p class="muted-note">Document a device you know exists but haven't discovered yet (offline gear, planned kit). A MAC address is required — it's the stable identity. The device is marked Expected.</p>
    <form class="annotate" id="create-host-form">
      <label>MAC address *</label><input type="text" id="ch-mac" placeholder="aa:bb:cc:dd:ee:ff" autocomplete="off">
      <label>IP address</label><input type="text" id="ch-ip" placeholder="10.0.0.5" autocomplete="off">
      <label>Display name</label><input type="text" id="ch-name">
      <label>Device / Hardware</label><input type="text" id="ch-class">
      <label>Model</label><input type="text" id="ch-model">
      <label>Notes</label><input type="text" id="ch-notes">
      <button type="submit" class="primary">Add device</button>
    </form>`;
  openPanel("detail");
  $("create-host-form").onsubmit = async (e) => {
    e.preventDefault();
    await mutate(async () => {
      try {
        const r = await post("/api/host/create", { mac: $("ch-mac").value, ip: $("ch-ip").value, display_name: $("ch-name").value, device_class: $("ch-class").value, model: $("ch-model").value, notes: $("ch-notes").value });
        toast(r.warning ? "Device added — " + r.warning : "Device added");
        openHost(r.stable_id); refresh();
      } catch (err) { toast(err.message); }
    });
  };
}

// openCreateSubnet documents a network by hand.
function openCreateSubnet() {
  $("detail-body").innerHTML = `
    <h2>Add subnet</h2>
    <p class="muted-note">Document a network Tessera hasn't seeded from UniFi or traffic.</p>
    <form class="annotate" id="create-subnet-form">
      <label>CIDR *</label><input type="text" id="cs-cidr" placeholder="10.0.0.0/24" autocomplete="off">
      <label>Name</label><input type="text" id="cs-name" placeholder="e.g. IoT VLAN">
      <label>VLAN id</label><input type="number" id="cs-vlan" min="0">
      <button type="submit" class="primary">Add subnet</button>
    </form>`;
  openPanel("detail");
  $("create-subnet-form").onsubmit = async (e) => {
    e.preventDefault();
    const vlan = $("cs-vlan").value ? Number($("cs-vlan").value) : undefined;
    await mutate(async () => {
      try {
        await post("/api/subnet/create", { cidr: $("cs-cidr").value, name: $("cs-name").value, vlan });
        toast("Subnet added"); closePanels(); refresh();
      } catch (err) { toast(err.message); }
    });
  };
}

// openConflicts is the dedicated conflict workflow: open disagreements (with a
// "keep this one" decision + note) and the log of resolved ones (with reopen).
async function openConflicts() {
  const data = await getJSON("/api/conflicts");
  const open = data.open || [], resolved = data.resolved || [];
  const admin = me.can_edit;

  const side = (c, which) => {
    const val = which === "a" ? c.value_a : c.value_b;
    const src = which === "a" ? c.source_a : c.source_b;
    const cnt = which === "a" ? c.count_a : c.count_b;
    const last = which === "a" ? c.last_seen_a : c.last_seen_b;
    const prov = `${cnt || 1} observation${(cnt || 1) === 1 ? "" : "s"}${last && !String(last).startsWith("0001") ? " · last " + fmtTime(last) : ""}`;
    const btn = admin
      ? `<button class="ghost keep" data-subject="${esc(c.subject)}" data-attr="${esc(c.attribute)}" data-value="${esc(val)}" data-source="${esc(src)}">Keep this</button>
         <button class="ghost prefer" data-attr="${esc(c.attribute)}" data-source="${esc(src)}" title="Across ALL devices, always use ${esc(src)} for ${esc(c.attribute)} — resolves this whole class of conflicts">Always prefer ${esc(src)} (all devices)</button>`
      : "";
    return `<div class="cf-side"><div><b>${esc(val)}</b> <span class="src">(${esc(src)})</span></div><div class="muted-note">${esc(prov)}</div>${btn}</div>`;
  };
  const precedence = data.precedence || [];
  const precAttrs = [["hostname", "Hostname"], ["model", "Model"], ["device_class", "Device / Hardware"], ["os_guess", "Operating System"]];
  const precSources = ["dns", "unifi", "active_rdns", "passive_mdns", "dhcp_leases", "proxmox", "active_snmp", "fingerbank", "inferred"];
  const addForm = admin ? `
    <div class="cf-card prec-add">
      <div class="prec-add-row">
        Always prefer
        <input list="prec-src-list" id="prec-src" value="dns" placeholder="source" class="prec-src-input">
        <datalist id="prec-src-list">${precSources.map((s) => `<option value="${esc(s)}">`).join("")}</datalist>
        for
        <select id="prec-attr">${precAttrs.map(([v, l]) => `<option value="${v}"${v === "hostname" ? " selected" : ""}>${l}</option>`).join("")}</select>
        <button class="ghost" id="prec-add-btn">Add rule</button>
      </div>
      <div class="muted-note">e.g. prefer <b>dns</b> for <b>hostname</b> so authoritative DNS names win over rDNS/UniFi guesses across every device.</div>
    </div>` : "";
  const precHTML = `
    <h3>Source-precedence policy <span class="badge">${precedence.length}</span></h3>
    <p class="muted-note">For these attributes, the chosen source's value always wins (manual annotations still override). Conflicts they cover are auto-resolved.</p>
    ${precedence.map((p) => `<div class="cf-card"><span class="mono">${esc(p.attribute)}</span> → always prefer <b>${esc(p.source)}</b>${admin ? ` <button class="ghost prec-clear" data-attr="${esc(p.attribute)}">Clear</button>` : ""}</div>`).join("")}
    ${addForm}`;

  const openHTML = open.length ? open.map((c) => `
    <div class="cf-card" data-subject="${esc(c.subject)}" data-attr="${esc(c.attribute)}">
      <div class="cf-head"><span class="mono">${esc(c.subject)}</span> · <b>${esc(c.attribute)}</b></div>
      <div class="cf-sides">${side(c, "a")}<span class="vs">vs</span>${side(c, "b")}</div>
      ${admin ? `<input type="text" class="cf-note" placeholder="note (optional) — why this is the source of truth">` : ""}
    </div>`).join("") : `<p class="muted-note">No open conflicts. 🎉</p>`;

  const resolvedHTML = resolved.length ? resolved.map((rr) => `
    <div class="cf-card resolved">
      <div class="cf-head"><span class="mono">${esc(rr.subject)}</span> · <b>${esc(rr.attribute)}</b>
        ${admin ? `<button class="ghost reopen" data-subject="${esc(rr.subject)}" data-attr="${esc(rr.attribute)}">Reopen</button>` : ""}</div>
      <div>source of truth: <b>${esc(rr.chosen_value || "—")}</b> ${rr.chosen_source ? `<span class="src">(${esc(rr.chosen_source)})</span>` : ""}</div>
      ${rr.note ? `<div class="cf-note-text">“${esc(rr.note)}”</div>` : ""}
      <div class="muted-note">resolved ${fmtTime(rr.resolved_at)}${rr.resolved_by ? " by " + esc(rr.resolved_by) : ""}</div>
    </div>`).join("") : `<p class="muted-note">Nothing resolved yet.</p>`;

  $("detail-body").innerHTML = `
    <h2>Conflicts</h2>
    <p class="muted-note">Sources disagree on a high-value attribute. Keep one value as the source of truth — it's written as an authoritative manual annotation, and the conflict moves to Resolved (the disagreement is recorded, not hidden).</p>
    <h3>Open <span class="badge">${open.length}</span></h3>
    ${openHTML}
    <h3>Resolved <span class="badge">${resolved.length}</span></h3>
    ${resolvedHTML}
    ${precHTML}`;

  if (admin) {
    for (const b of $("detail-body").querySelectorAll(".keep")) {
      b.onclick = async () => {
        const note = b.closest(".cf-card").querySelector(".cf-note");
        b.disabled = true;
        try {
          await post("/api/conflict/resolve", {
            subject: b.dataset.subject, attribute: b.dataset.attr,
            value: b.dataset.value, source: b.dataset.source, note: note ? note.value : "",
          });
          toast("Resolved"); openConflicts(); refresh();
        } catch (e) { toast(e.message); b.disabled = false; }
      };
    }
    for (const b of $("detail-body").querySelectorAll(".reopen")) {
      b.onclick = async () => {
        b.disabled = true;
        try { await post("/api/conflict/reopen", { subject: b.dataset.subject, attribute: b.dataset.attr }); toast("Reopened"); openConflicts(); refresh(); }
        catch (e) { toast(e.message); b.disabled = false; }
      };
    }
    for (const b of $("detail-body").querySelectorAll(".prefer")) {
      b.onclick = async () => {
        if (!confirm(`Always prefer “${b.dataset.source}” for ${b.dataset.attr}? This resolves every current and future conflict on that attribute where ${b.dataset.source} is a side.`)) return;
        try { await post("/api/conflict/precedence", { attribute: b.dataset.attr, source: b.dataset.source }); toast("Policy set"); openConflicts(); refresh(); }
        catch (e) { toast(e.message); }
      };
    }
    for (const b of $("detail-body").querySelectorAll(".prec-clear")) {
      b.onclick = async () => {
        try { await post("/api/conflict/precedence", { attribute: b.dataset.attr, source: "" }); toast("Policy cleared"); openConflicts(); refresh(); }
        catch (e) { toast(e.message); }
      };
    }
    const addBtn = $("prec-add-btn");
    if (addBtn) addBtn.onclick = async () => {
      const attribute = $("prec-attr").value;
      const source = $("prec-src").value.trim();
      if (!source) { toast("Enter a source"); return; }
      try { await post("/api/conflict/precedence", { attribute, source }); toast("Policy set"); openConflicts(); refresh(); }
      catch (e) { toast(e.message); }
    };
  }
  openPanel("detail");
}

// ── the device ledger (design-2.0 §6) ────────────────────────────────────────
// ledger.js renders the evidence; this part adds the actions and wires them.
// openHost shows the full ledger in the device dialog; the network floor's
// right column shows the same claims for the selected device (renderSelection).
const LEDGER = window.TesseraLedger;
const ICON = (n) => window.TesseraIcons.svg(n);

// The exclusion reaches from E2, each explained in one line where it is chosen.
const REACH_ONE_LINE = Object.fromEntries(KO.REACHES.map((r) => [r, KO.reachChoice(r)]));

// keepOutTargets lists what a Keep out from the ledger can exclude, the
// usual choice first. A fixed hardware address follows the device to any
// address. A randomized one is the device's own choice and can change, so
// the address it holds now is offered beside it, and neither is promised to
// follow it.
function keepOutTargets(d) {
  const ifs = d.interfaces || [];
  const ip = ((d.addresses || [])[0] || {}).ip;
  const fixed = ifs.find((i) => !i.is_randomized);
  if (fixed) return [{ target: fixed.mac, what: "its hardware address, so it follows the device to any address" }];
  const out = [];
  if (ifs[0]) out.push({ target: ifs[0].mac, what: "its hardware address, which is randomized: the device can change it, and the exclusion will not follow a new one" });
  if (ip) out.push({ target: ip, what: "the address it holds now, which another device can hold later" });
  return out;
}

// claimHint says, under an edit field, where the value shown came from and
// what saving or clearing it will do.
function claimHint(d, kind) {
  const c = (d.claims || []).find((x) => x.kind === kind);
  if (c && c.by === "manual") return "You set this. Clear it to hand it back to the sources.";
  if (c && c.value && c.by) return `Now from ${esc(LEDGER.sourcePhrase(c.by))}. What you enter is held over every source.`;
  return "No source has said. What you enter is held over every source.";
}

// ledgerExclusions states each exclusion in effect, in one line, with a way
// to remove the ones the controller did not set.
function ledgerExclusions(h, canEdit) {
  return exclList(h).map((x) => {
    const see = ` <a href="#exclusions?id=${x.id}">See exclusion ${x.id}</a>`;
    // A mark through a last-known address names another device's
    // exclusion; its reason says so, and removing it is not this device's
    // business.
    if (x.via === "last-known-address") {
      return `<p class="note kept-out"><b>${esc(KO.reachLabel("no-probe"))}.</b> ${esc(x.reason || "")}${see}</p>`;
    }
    const by = x.origin === "controller" ? "the controller" : x.origin === "suggested" ? "Tessera, as a suspected decoy" : "an operator";
    const del = canEdit && x.origin !== "controller"
      ? ` <button type="button" class="button quiet" data-excl-del="${x.id}">Remove</button>` : "";
    return `<p class="note kept-out"><b>${esc(KO.reachLabel(x.reach))}.</b> ${esc((KO.REACH[x.reach] || {}).line || "")} Set by ${esc(by)} on ${esc(x.target)}${x.reason ? ": " + esc(x.reason) : ""}.${see}${del}</p>`;
  }).join("");
}

// noProbeReason says why a rescan would be refused (E2), or "" if it would not.
function noProbeReason(h) {
  const x = exclList(h).find((m) => m.reach === "no-probe" || m.reach === "hidden");
  // The words of the server's 409 (B1), so the button and a refused request
  // name the same exclusion the same way.
  return x ? `Rescan is off: this device is excluded from probing (exclusion ${x.id} on ${x.target}${x.reason ? ": " + x.reason : ""}).` : "";
}

function ledgerActions(d) {
  const h = d.host;
  const named = LEDGER.identified(d) || h.display_name;
  const refused = noProbeReason(h);
  const btn = (form, cls, icon, label) =>
    `<button type="button" class="button${cls}" data-form="${form}" aria-expanded="false" aria-controls="lf-${form}">${ICON(icon)}${label}</button>`;
  return `<div class="actions ledger-actions" role="group" aria-label="Actions">` +
    (named ? btn("correct", " primary", "correct", "Correct a claim") + btn("rename", "", "rename", "Rename")
      : btn("rename", " primary", "rename", "Name this device") + btn("correct", "", "correct", "Correct a claim")) +
    btn("notes", "", "rename", "Notes and tags") +
    btn("keepout", "", "keep-out", "Keep out") +
    `<button type="button" class="button" id="ledger-rescan"${refused ? ' aria-disabled="true" aria-describedby="ledger-rescan-why"' : ""}>${ICON("rescan")}Rescan</button>` +
    `</div>` +
    (refused ? `<p class="note" id="ledger-rescan-why">${esc(refused)}</p>` : "") +
    `<p class="note ledger-status" id="ledger-status"></p>` +
    ledgerForms(d);
}

function ledgerForms(d) {
  const h = d.host;
  const kos = keepOutTargets(d);
  const field = (id, label, value, hint, attrs) =>
    `<div class="control"><label for="${id}">${label}</label><input class="input" type="text" id="${id}" value="${esc(value || "")}"${hint ? ` aria-describedby="${id}-hint"` : ""}${attrs || ""}>` +
    (hint ? `<p class="hint" id="${id}-hint">${hint}</p>` : "") + `</div>`;
  const submit = (label) => `<div class="actions"><button type="submit" class="button primary">${label}</button><button type="button" class="button quiet" data-cancel>Cancel</button></div>`;
  return `<form id="lf-correct" class="ledger-form hidden" aria-label="Correct a claim">` +
    `<p class="note">Only what you change is saved. A value you set is held over every source until you clear it, which hands it back to the sources.</p>` +
    field("lf-kind", "Kind", h.device_class, claimHint(d, "kind"), ' placeholder="For example: NAS, printer, camera"') +
    field("lf-model", "Model", h.model, claimHint(d, "model")) +
    submit("Save correction") + `</form>` +
    `<form id="lf-rename" class="ledger-form hidden" aria-label="Rename">` +
    field("lf-name", "Name", h.display_name, "Shown everywhere in Tessera in place of the name the sources give. " + claimHint(d, "name")) +
    submit("Rename") + `</form>` +
    `<form id="lf-notes" class="ledger-form hidden" aria-label="Notes and tags">` +
    `<div class="control"><label for="lf-note">Notes</label><textarea class="input" id="lf-note" rows="3">${esc(h.notes || "")}</textarea></div>` +
    field("lf-tags", "Tags", (h.tags || []).join(", "), "Separate tags with commas.") +
    `<label class="check"><input type="checkbox" id="lf-expected"${h.is_expected ? " checked" : ""}> Expected on this network</label>` +
    submit("Save notes") + `</form>` +
    `<form id="lf-keepout" class="ledger-form hidden" aria-label="Keep out">` +
    (kos.length
      ? (kos.length === 1
        ? `<p class="note">Applies to ${esc(kos[0].target)}, ${esc(kos[0].what)}.</p>`
        : `<fieldset class="reach"><legend>Keep out by</legend>` + kos.map((k, i) =>
          `<label class="check"><input type="radio" name="lf-target" value="${esc(k.target)}"${i === 0 ? " checked" : ""}> ${esc(k.target)}, ${esc(k.what)}.</label>`).join("") + `</fieldset>`) +
        `<fieldset class="reach"><legend>What Tessera should stop doing</legend>` +
        ["no-probe", "no-alert", "hidden"].map((r, i) =>
          `<label class="check"><input type="radio" name="lf-reach" value="${r}"${i === 0 ? " checked" : ""}> ${esc(REACH_ONE_LINE[r])}</label>`).join("") +
        `</fieldset>` +
        field("lf-reason", "Reason", "", "One line, kept with the exclusion so the next person knows why.") +
        `<div class="control"><label for="lf-days">Ends</label><select class="select" id="lf-days"><option value="">Never</option><option value="7">In 7 days</option><option value="30">In 30 days</option><option value="90">In 90 days</option></select></div>` +
        submit("Keep out")
      : `<p class="note">Tessera has neither a hardware address nor an address for this device, so there is nothing to keep out.</p>`) +
    `</form>`;
}

// settleConflict offers each side of a disagreement as the answer to keep.
function settleConflict(c) {
  const f = c.conflict;
  const keep = (v, s) => `<button type="button" class="button" data-settle="${esc(f.attribute)}" data-value="${esc(v)}" data-source="${esc(s)}">Keep “${esc(v)}”</button>`;
  return `<div class="actions settle">${keep(f.value_a, f.source_a)}${keep(f.value_b, f.source_b)}</div>`;
}

// ledgerCorrections lists what a value set by hand overrode, when Tessera
// still concludes otherwise, with "Report this" downloads (2.0 E7). The
// fixture and issue text are built and redacted by this server and only
// downloaded; nothing is sent anywhere. The full corrections screen is U6.
// The words are the corrections screen's (sees.js), so both read alike.
async function ledgerCorrections(stableId) {
  let c;
  try { c = await getJSON("/api/v1/corrections?id=" + encodeURIComponent(stableId)); } catch { return ""; }
  const host = (c.hosts || [])[0];
  if (!host || host.stable_id !== stableId || !(host.overrides || []).length) return "";
  const items = host.overrides.map((o) => `<li>${esc(window.TesseraSees.overrideText(o, me.can_edit))}</li>`).join("");
  return `<h3>Corrections</h3><ul class="record">${items}</ul>` +
    window.TesseraSees.reportLinksHTML(stableId, host.display_name || stableId) +
    `<p class="note">${esc(window.TesseraSees.REPORT_NOTE)} <a href="#corrections">See every correction</a></p>`;
}

// ledgerMore is the rest of the full ledger: availability, findings, the raw
// record, merge and split, the icon, and forgetting the device.
async function ledgerMore(d) {
  const h = d.host;
  const canEdit = me.can_edit;
  let html = `<h3>Notes</h3>` +
    (h.notes ? `<p class="notes-text">${esc(h.notes)}</p>` : "") +
    ((h.tags || []).length ? `<div class="tags">${tagChips(h.tags, false)}</div>` : "") +
    `<p class="note">${h.is_expected ? "Marked as expected on this network." : "Not yet marked as expected."}` +
    `${!h.notes && !(h.tags || []).length ? " No notes or tags." : ""}</p>`;
  const av = d.availability;
  if (av) {
    html += `<h3>Availability</h3><p class="note">${av.online ? "Online" : "Offline"} since ${esc(fmtTime(av.since))}. ` +
      `Up ${esc(uptimePct(av.uptime_24h))} of the last day, ${esc(uptimePct(av.uptime_7d))} of the last week and ${esc(uptimePct(av.uptime_30d))} of the last 30 days.</p>`;
  }
  if (d.sec_findings) {
    html += `<div class="finding"><b>${d.sec_findings === 1 ? "1 security finding" : d.sec_findings + " security findings"}${d.sec_high ? `, ${d.sec_high} high` : ""}.</b>` +
      `<button type="button" class="button quiet" id="ledger-findings">Show findings</button></div>`;
  }
  if (d.sec_accepted) {
    html += `<p class="note">${d.sec_accepted === 1 ? "1 finding on this device is" : `${d.sec_accepted} findings on this device are`} accepted as intentional. <a href="#accepted">See accepted findings</a></p>`;
  }
  const xbtn = (attrs, what) => canEdit ? ` <button type="button" class="button quiet art-del" ${attrs} aria-label="Delete ${esc(what)}">Delete</button>` : "";
  const ipById = {};
  (d.addresses || []).forEach((a) => { ipById[a.id] = a.ip; });
  const primaryIP = ((d.addresses || [])[0] || {}).ip || "";
  const list = (items) => items.length ? `<ul class="record">${items.join("")}</ul>` : `<p class="note">None.</p>`;
  const obsRows = (d.observations || []).map((o) =>
    `<tr><td><time datetime="${esc(o.observed_at)}">${esc(fmtTime(o.observed_at))}</time></td><td>${esc(LEDGER.sourceLabel(o.source))}</td><td>${esc(o.attribute)}</td><td>${esc(o.value)}</td><td class="num">${o.confidence}</td>` +
    (canEdit ? `<td>${xbtn(`data-kind="observation" data-id="${o.id}"`, "this observation")}</td>` : "") + `</tr>`).join("");
  html += await ledgerCorrections(h.stable_id);
  html += `<h3>More</h3>` +
    `<details class="more"><summary>Everything Tessera recorded (${(d.observations || []).length})</summary>` +
    `<h4>Hardware addresses</h4>` + list((d.interfaces || []).map((i) => `<li>${esc(i.mac)}${i.is_randomized ? ", randomized" : ""}${i.oui_vendor ? ", " + esc(i.oui_vendor) : ""}${xbtn(`data-kind="interface" data-mac="${esc(i.mac)}"`, i.mac)}</li>`)) +
    `<h4>Addresses</h4>` + list((d.addresses || []).map((a) => `<li>${esc(a.ip)}, ${esc(a.state)}${a.dhcp ? ", DHCP " + esc(a.dhcp) : ""}, last seen ${esc(fmtTime(a.last_seen))}${xbtn(`data-kind="address" data-ip="${esc(a.ip)}"`, a.ip)}</li>`)) +
    `<h4>Services</h4>` + list((d.services || []).map((s) => `<li>${esc(s.port)}/${esc(s.proto)}${s.banner ? ", " + esc(s.banner) : ""}${xbtn(`data-kind="service" data-ip="${esc(ipById[s.address_id] || primaryIP)}" data-proto="${esc(s.proto)}" data-port="${s.port}"`, s.port + "/" + s.proto)}</li>`)) +
    `<h4>Switch ports</h4>` + list((d.topology || []).map((t) => `<li>${esc(t.switch)} port ${esc(t.switch_port)}</li>`)) +
    `<h4>Observations</h4><div class="table-scroll"><table class="evidence"><thead><tr><th scope="col">When</th><th scope="col">Source</th><th scope="col">Attribute</th><th scope="col">Value</th><th scope="col" class="num">Confidence</th>${canEdit ? '<th scope="col"><span class="sr-only">Delete</span></th>' : ""}</tr></thead><tbody>${obsRows}</tbody></table></div>` +
    `<p class="note">Identity key: ${esc(h.stable_id)}</p></details>`;
  if (!canEdit) return html;

  const otherHosts = (hostsData || []).filter((x) => x.stable_id !== h.stable_id)
    .map((x) => `<option value="${esc(x.stable_id)}">${esc(x.display_name || x.stable_id)}${(x.ips || [])[0] ? ", " + esc(x.ips[0]) : ""}</option>`).join("");
  html += `<details class="more"><summary>Merge or split</summary>` +
    `<p class="note">Merge when two records are one physical device (two network stacks, a randomized hardware address, or an address seen before its hardware address). The other record folds into this one; Split undoes it.</p>` +
    ((d.merged_from || []).length ? `<ul class="record">${d.merged_from.map((s) => `<li>Merged from ${esc(s)} <button type="button" class="button quiet unmerge" data-sec="${esc(s)}">Split</button></li>`).join("")}</ul>` : "") +
    `<div class="control"><label for="merge-target">Device to merge into this one</label><select class="select" id="merge-target"><option value="">Choose a device</option>${otherHosts}</select></div>` +
    `<button type="button" class="button" id="merge-btn">Merge</button></details>`;
  html += `<details class="more"><summary>Icon</summary><div class="icon-picker" id="icon-picker" role="group" aria-label="Icon">` +
    `<button type="button" class="icon-tile ${h.icon ? "" : "sel"}" data-icon="" aria-pressed="${!h.icon}" aria-label="Automatic" title="Automatic">A</button>` +
    (await loadIcons()).map((i) => `<button type="button" class="icon-tile ${h.icon === i.id ? "sel" : ""}" data-icon="${esc(i.id)}" aria-pressed="${h.icon === i.id}" title="${esc(i.id)}" aria-label="${esc(i.id)}"><span class="ic" style="${iconStyle(i.url, "var(--ink)")}"></span></button>`).join("") +
    `</div></details>`;
  html += `<div class="actions forget"><button type="button" class="button danger" id="forget-host">Forget device</button></div>` +
    `<p class="note">Forgetting deletes everything Tessera recorded about it. If it is still on the network, it comes back as a new device.</p>`;
  return html;
}

// ledgerSay reports the result of an action in the ledger's status line (read
// out by screen readers) and as a toast.
// quiet keeps it off the page when the same words are already showing, so it
// is announced without being printed twice.
//
// The announcement goes to #ledger-live, which sits in the dialog outside the
// ledger's redrawn body, so a redraw after the action cannot wipe it before a
// screen reader reads it. It is emptied first so the same words twice are
// announced twice.
let ledgerLast = { msg: "", quiet: false };
function ledgerSay(msg, quiet) {
  ledgerLast = { msg, quiet: Boolean(quiet) };
  showLedgerStatus();
  const live = $("ledger-live");
  live.textContent = "";
  setTimeout(() => { live.textContent = msg; }, 50);
  toast(msg);
}
function showLedgerStatus() {
  for (const s of document.querySelectorAll(".ledger-status")) {
    s.classList.toggle("sr-only", ledgerLast.quiet);
    s.textContent = ledgerLast.msg;
  }
}

// reopenLedger redraws the ledger after an action, keeps the result of the
// action on screen, and puts focus back on its title, so a keyboard user
// does not land at the top of the page.
async function reopenLedger(id) {
  await openHost(id);
  showLedgerStatus();
  const t = $("ledger-title");
  if (t) t.focus();
  refresh();
}

// wireLedger connects the actions in the device dialog's ledger.
function wireLedger(root, d, id) {
  const h = d.host;
  const again = () => reopenLedger(id);
  for (const b of root.querySelectorAll("[data-form]")) {
    b.onclick = () => {
      const form = root.querySelector("#lf-" + b.dataset.form);
      const open = form.classList.contains("hidden");
      for (const f of root.querySelectorAll(".ledger-form")) f.classList.add("hidden");
      for (const x of root.querySelectorAll("[data-form]")) x.setAttribute("aria-expanded", "false");
      if (!open) return;
      form.classList.remove("hidden");
      b.setAttribute("aria-expanded", "true");
      const first = form.querySelector("input, textarea, select");
      if (first) first.focus();
    };
  }
  for (const c of root.querySelectorAll("[data-cancel]")) {
    c.onclick = () => {
      const form = c.closest("form");
      form.classList.add("hidden");
      const opener = root.querySelector(`[data-form="${form.id.slice(3)}"]`);
      if (opener) { opener.setAttribute("aria-expanded", "false"); opener.focus(); }
    };
  }
  // done is the result message, or a function of the reply that returns it.
  const annotate = async (body, done) => {
    await mutate(async () => {
      try {
        const res = await post("/api/host/annotate", { stable_id: h.stable_id, ...body });
        ledgerSay(typeof done === "function" ? done(res) : done);
        await again();
      } catch (e) { ledgerSay(e.message); }
    });
  };
  const on = (fid, fn) => { const f = root.querySelector("#" + fid); if (f) f.onsubmit = (e) => { e.preventDefault(); fn(f); }; };
  // Only what changed is sent; an emptied field is cleared, which hands it
  // back to the sources instead of pinning an empty value.
  const correct = (fields, done) => {
    const body = LEDGER.correction(fields);
    if (!body) { ledgerSay("Nothing changed"); return; }
    annotate(body, (res) => LEDGER.clearResult(body, res, done));
  };
  on("lf-correct", (f) => correct({
    device_class: [h.device_class, f.querySelector("#lf-kind").value],
    model: [h.model, f.querySelector("#lf-model").value],
  }, "Correction saved"));
  on("lf-rename", (f) => correct({ display_name: [h.display_name, f.querySelector("#lf-name").value] }, "Renamed"));
  on("lf-notes", (f) => annotate({ notes: f.querySelector("#lf-note").value, tags: splitList(f.querySelector("#lf-tags").value), is_expected: f.querySelector("#lf-expected").checked }, "Notes saved"));
  on("lf-keepout", async (f) => {
    const kos = keepOutTargets(d);
    if (!kos.length) return;
    const picked = f.querySelector('input[name="lf-target"]:checked');
    const body = { target: picked ? picked.value : kos[0].target, reach: f.querySelector('input[name="lf-reach"]:checked').value, reason: f.querySelector("#lf-reason").value.trim() };
    const days = parseInt(f.querySelector("#lf-days").value, 10);
    if (days > 0) body.expires_in_days = days;
    await mutate(async () => {
      try { await post("/api/exclusions", body); ledgerSay("Kept out"); await again(); }
      catch (e) { ledgerSay("Could not keep it out: " + e.message); }
    });
  });
  for (const b of root.querySelectorAll("[data-excl-del]")) {
    b.onclick = async () => {
      if (!confirm("Remove this exclusion? Tessera starts probing, alerting on or listing the device again.")) return;
      await mutate(async () => {
        try { await api("DELETE", "/api/exclusions/" + b.dataset.exclDel); ledgerSay("Exclusion removed"); await again(); }
        catch (e) { ledgerSay(e.message); }
      });
    };
  }
  for (const b of root.querySelectorAll("[data-settle]")) {
    b.onclick = async () => {
      await mutate(async () => {
        try {
          await post("/api/conflict/resolve", { subject: h.stable_id, attribute: b.dataset.settle, value: b.dataset.value, source: b.dataset.source });
          ledgerSay(`Kept “${b.dataset.value}”`); await again();
        } catch (e) { ledgerSay(e.message); }
      });
    };
  }
  const rb = root.querySelector("#ledger-rescan");
  if (rb) rb.onclick = async () => {
    // Refused before it is sent when an exclusion keeps the device out of
    // probing; the server refuses it too (E2), and says why.
    if (rb.getAttribute("aria-disabled") === "true") { ledgerSay(noProbeReason(h), true); return; }
    rb.disabled = true;
    ledgerSay("Rescanning");
    try {
      const res = await post("/api/host/rescan", { stable_id: h.stable_id });
      ledgerSay(`Rescanned ${res.probed === 1 ? "1 address" : res.probed + " addresses"}`);
      await again();
    } catch (e) { ledgerSay("Rescan refused: " + e.message); rb.disabled = false; }
  };
  const fb = root.querySelector("#forget-host");
  if (fb) fb.onclick = () => forgetDevice(h.stable_id, h.display_name);
  const sf = root.querySelector("#ledger-findings");
  if (sf) sf.onclick = () => { closePanels(); showView("security"); };
  for (const tile of root.querySelectorAll("#icon-picker .icon-tile")) {
    tile.onclick = () => annotate({ icon: tile.dataset.icon }, "Icon set");
  }
  for (const b of root.querySelectorAll(".art-del")) {
    b.onclick = async (e) => {
      e.stopPropagation();
      const k = b.dataset.kind;
      if (!confirm(`Delete this ${k}?\n\nThis removes its stored observations. If it is still on the network it will be seen again on the next scan.`)) return;
      const body = { stable_id: h.stable_id, kind: k };
      if (k === "observation") body.id = +b.dataset.id;
      else if (k === "address") body.ip = b.dataset.ip;
      else if (k === "interface") body.mac = b.dataset.mac;
      else if (k === "service") { body.ip = b.dataset.ip; body.proto = b.dataset.proto; body.port = +b.dataset.port; }
      await mutate(async () => {
        try { const r = await post("/api/host/delete-artifact", body); ledgerSay(`Removed ${r.observations_removed} records`); await again(); }
        catch (err) { ledgerSay(err.message); }
      });
    };
  }
  const mb = root.querySelector("#merge-btn");
  if (mb) mb.onclick = async () => {
    const sec = root.querySelector("#merge-target").value;
    if (!sec) { ledgerSay("Choose a device to merge into this one"); return; }
    if (!confirm(`Merge that device into “${h.display_name || h.stable_id}”? They will be treated as one device.`)) return;
    await mutate(async () => {
      try { await post("/api/host/merge", { primary: h.stable_id, secondary: sec }); ledgerSay("Merged"); await again(); }
      catch (err) { ledgerSay(err.message); }
    });
  };
  for (const b of root.querySelectorAll(".unmerge")) {
    b.onclick = async () => {
      await mutate(async () => {
        try { await post("/api/host/unmerge", { secondary: b.dataset.sec }); ledgerSay("Split"); await again(); }
        catch (err) { ledgerSay(err.message); }
      });
    };
  }
}

async function openHost(id) {
  let d;
  try { d = await getJSON("/api/host?id=" + encodeURIComponent(id)); }
  catch { toast("That device is no longer here. It may have been forgotten or merged."); return; }
  const canEdit = me.can_edit;
  const body = $("detail-body");
  body.className = "ledger";
  body.innerHTML = LEDGER.render(d, {
    mode: "full", titleId: "ledger-title", canEdit,
    extra: ledgerExclusions(d.host, canEdit),
    actions: canEdit ? ledgerActions(d) : "",
    conflictActions: canEdit ? settleConflict : null,
  }) + await ledgerMore(d);
  $("detail").setAttribute("aria-labelledby", "ledger-title");
  wireLedger(body, d, id);
  openPanel("detail");
}

// ── settings ─────────────────────────────────────────────────────────────────

async function openSettings() {
  const [s, users, allIcons, statuses, auditResp, tokens] = await Promise.all([
    getJSON("/api/settings"), getJSON("/api/users"), loadIcons(true), getJSON("/api/status").catch(() => []),
    getJSON("/api/audit").catch(() => ({ entries: [] })), getJSON("/api/tokens").catch(() => []),
  ]);
  const audit = auditResp.entries || [];
  const customIcons = allIcons.filter((i) => i.source === "custom");
  const e = s.editable, flags = s.secrets_set, canSec = s.can_store_secrets;
  const statusByName = {};
  for (const st of statuses || []) statusByName[st.name] = st;
  const statusBadge = (name) => {
    const st = statusByName[name];
    if (!st) return "";
    const cls = st.state === "ok" ? "ok" : st.state === "error" ? "err" : "idle";
    const dot = st.state === "idle" ? "○" : "●";
    const when = st.last_run && !st.last_run.startsWith("0001") ? " · " + fmtTime(st.last_run) : "";
    const detail = (st.state === "error" ? (st.err || "error") : (st.detail || st.state)) + when;
    return `<span class="status-badge ${cls}" title="${esc(detail)}">${dot} ${esc(st.state)}</span>`;
  };
  const secField = (id, label, isSet) => `
    <div class="field"><label>${label} ${isSet ? '<span class="conf">(set — leave blank to keep)</span>' : ""}</label>
      <input type="password" id="${id}" placeholder="${isSet ? "••••••••" : "not set"}" ${canSec ? "" : "disabled"}></div>`;
  const txt = (id, label, val) => `<div class="field"><label>${label}</label><input type="text" id="${id}" value="${esc(val ?? "")}"></div>`;
  const chk = (id, label, on) => `<div class="field row"><input type="checkbox" id="${id}" ${on ? "checked" : ""}><label>${label}</label></div>`;

  // Proxmox VE: up to 5 instances, each with its own URL + auth (token OR user/pass).
  const pxInstances = e.proxmox_instances || [];
  const pxTokFlags = flags.proxmox_tokens_set || [];
  const pxPassFlags = flags.proxmox_passwords_set || [];
  // Mirror app.go's index-based collector naming (unique regardless of label) so
  // the status badge resolves and duplicate labels never collapse to one badge.
  const pxName = (i) => (i === 0 ? "proxmox" : "proxmox:" + (i + 1));
  const pxSlot = (i) => {
    const inst = pxInstances[i] || {};
    const mode = inst.auth_mode || "token";
    const hidden = i > 0 && !inst.base_url; // slot 0 always shown; extras revealed via "Add"
    const heading = `Instance ${i + 1}${i === 0 ? " · primary" : ""}${inst.name ? " — " + esc(inst.name) : ""}`;
    return `<div class="px-inst" data-px="${i}" ${hidden ? 'style="display:none"' : ""}>
      <div class="px-inst-head">${heading} ${statusBadge(pxName(i))}</div>
      ${txt(`set-px-name-${i}`, "Label (optional)", inst.name)}
      ${txt(`set-px-url-${i}`, "Base URL (https://proxmox.lan:8006)", inst.base_url)}
      ${chk(`set-px-verify-${i}`, "Verify TLS", inst.verify_tls)}
      <div class="field"><label>Authentication</label><select id="set-px-auth-${i}" class="px-auth" data-px="${i}">
        <option value="token" ${mode === "token" ? "selected" : ""}>API token</option>
        <option value="password" ${mode === "password" ? "selected" : ""}>Username + password</option></select></div>
      <div class="px-tok-${i}" ${mode === "password" ? 'style="display:none"' : ""}>
        ${secField(`set-px-token-${i}`, "API token (user@realm!tokenid=secret)", pxTokFlags[i])}</div>
      <div class="px-pass-${i}" ${mode === "token" ? 'style="display:none"' : ""}>
        ${txt(`set-px-user-${i}`, "Username (user@realm, e.g. root@pam)", inst.username)}
        ${secField(`set-px-pass-${i}`, "Password", pxPassFlags[i])}</div>
      <button class="btn" id="btn-test-px-${i}">Test</button><span class="test-result" id="tr-px-${i}"></span>
    </div>`;
  };
  const pxSlots = [0, 1, 2, 3, 4].map(pxSlot).join("");

  $("settings-body").innerHTML = `
    <h2>Settings</h2>
    ${s.restart_pending ? `<div class="restart-banner"><span>A change needs a restart to apply.</span><button class="btn" id="btn-restart">Restart now</button></div>` : ""}
    ${s.secret_decrypt_failures ? `<div class="restart-banner warn"><span>⚠ ${s.secret_decrypt_failures} stored secret(s) could not be decrypted — usually a backup restored onto a server with a different <code>secret.key</code>. Re-enter the affected credentials, or restore <code>secret.key</code> from the original server.</span></div>` : ""}

    <div class="settings-section"><h3>Server</h3>
      ${txt("set-listen", "Listen address (host:port)", e.api_listen_addr)}
      ${chk("set-tls", "Serve over HTTPS (self-signed)", e.tls_enabled)}
      <p class="muted-note">Changing the bind/port needs a restart.</p>
    </div>

    <div class="settings-section"><h3>UniFi controller ${statusBadge("unifi")}</h3>
      ${chk("set-unifi-en", "Enabled", e.unifi_enabled)}
      ${txt("set-unifi-url", "Base URL (e.g. https://192.168.1.1)", e.unifi_base_url)}
      <p class="muted-note">UniFi OS console (UDM/UDR/Cloud Key): keep path prefix <code>/proxy/network</code>. Software controller on :8443: blank prefix. Use a <b>local</b> admin account, not a UI.com cloud login (MFA breaks it).</p>
      ${txt("set-unifi-prefix", "Path prefix", e.unifi_path_prefix)}
      ${txt("set-unifi-site", "Site", e.unifi_site)}
      ${chk("set-unifi-verify", "Verify TLS", e.unifi_verify_tls)}
      ${secField("set-unifi-user", "Username", flags.unifi_username_set)}
      ${secField("set-unifi-pass", "Password", flags.unifi_password_set)}
      ${secField("set-unifi-key", "API key (alternative to user/pass)", flags.unifi_api_key_set)}
      <button class="btn" id="btn-test-unifi">Test connection</button><span class="test-result" id="tr-unifi"></span>
    </div>

    <div class="settings-section"><h3>Proxmox VE</h3>
      ${chk("set-px-en", "Enabled", e.proxmox_enabled)}
      <p class="muted-note">Pulls VM/CT inventory so guests get named + classified from the hypervisor. Up to 5 clusters/nodes, each with its own auth. Read-only either way — an API token (Datacenter → API Tokens, grant <code>PVEAuditor</code> on <code>/</code>) or a username+password (<code>user@realm</code>, e.g. <code>root@pam</code>).</p>
      ${pxSlots}
      <button class="ghost" id="btn-px-add">+ Add Proxmox instance</button>
    </div>

    <div class="settings-section"><h3>SNMP</h3>
      ${txt("set-snmp-comms", "Community strings (comma-separated, tried in order)", (e.snmp_communities || []).join(", "))}
      <div class="field"><label>Test against device IP</label><input type="text" id="set-snmp-ip" placeholder="10.0.0.1"></div>
      <button class="btn" id="btn-test-snmp">Test SNMP</button><span class="test-result" id="tr-snmp"></span>
      <p class="muted-note">Visible by design — SNMP community strings are low-sensitivity. The active prober tries each in order; the first a device answers wins. A legacy <code>TESSERA_SNMP_COMMUNITY</code> env value still works and is merged in.</p>
    </div>

    <div class="settings-section"><h3>Fingerbank ${statusBadge("fingerbank")}</h3>
      ${chk("set-fb-en", "Enabled (sends DHCP fingerprints to a third party)", e.fingerbank_enabled)}
      <div class="field"><label>Mode</label><select id="set-fb-mode">
        <option value="api" ${e.fingerbank_mode === "api" ? "selected" : ""}>api</option>
        <option value="local_db" ${e.fingerbank_mode === "local_db" ? "selected" : ""}>local_db</option>
        <option value="off" ${e.fingerbank_mode === "off" ? "selected" : ""}>off</option></select></div>
      ${secField("set-fb-key", "API key", flags.fingerbank_key_set)}
      <button class="btn" id="btn-test-fb">Test API key</button><span class="test-result" id="tr-fb"></span>
    </div>

    <div class="settings-section"><h3>Alerts</h3>
      ${chk("set-al-en", "Enabled — notify on network changes", e.alerts_enabled)}
      <div class="field"><label>Destination</label><select id="set-al-kind">
        ${["webhook", "slack", "discord", "ntfy"].map((k) => `<option value="${k}" ${e.alerts_kind === k ? "selected" : ""}>${k}</option>`).join("")}
      </select></div>
      ${secField("set-al-url", "Webhook / ntfy URL", flags.alert_url_set)}
      <p class="muted-note">Slack/Discord: paste the channel's incoming-webhook URL. ntfy: the topic URL (e.g. https://ntfy.sh/my-topic). webhook: any endpoint that accepts a JSON POST.</p>
      <div class="tech-grid">
        ${chk("set-al-new", "New device", e.alert_new_device)}
        ${chk("set-al-off", "Device offline", e.alert_offline)}
        ${chk("set-al-on", "Device back online", e.alert_online)}
        ${chk("set-al-ip", "IP changed", e.alert_ip_changed)}
        ${chk("set-al-cf", "New conflict", e.alert_conflict)}
        ${chk("set-al-risk", "Risky service appeared", e.alert_risky_service)}
      </div>
      <button class="btn" id="btn-test-alert">Send test alert</button><span class="test-result" id="tr-alert"></span>
      <p class="muted-note">Changes apply after a restart. The first run after enabling learns the current devices silently (no flood).</p>
    </div>

    <div class="settings-section"><h3>Active prober</h3>
      ${chk("set-ap-en", "Enabled", e.active_probe_enabled)}
      ${txt("set-ap-subnets", "Subnets (comma-separated CIDRs)", (e.active_probe_subnets || []).join(", "))}
      ${txt("set-ap-ports", "TCP ports to scan (comma-separated)", (e.active_probe_tcp_ports || []).join(", "))}
      ${txt("set-ap-uports", "UDP ports to scan (comma-separated)", (e.active_probe_udp_ports || []).join(", "))}
      <p class="muted-note">Only the ports you list here are probed, and an identity probe never runs on a port the scan did not find: 445 or 3389 for the Windows release, 8006 for Proxmox VE, 62078 for the iOS family, and 7000/49152 for an Apple device's exact model and OS build. Clearing this field restores the defaults (22, 80, 443, 445, 3389, 161, 5000, 7000, 8006, 49152, 62078) — to scan no TCP ports at all, turn off <em>TCP connect scan</em> under Discovery. Leave UDP blank to skip UDP scanning. Common UDP services: 53 (DNS), 123 (NTP), 161 (SNMP), 500 (IKE), 1900 (SSDP), 5353 (mDNS).</p>
      ${txt("set-ap-iface", "Egress interface (blank = default route)", e.active_probe_interface)}
    </div>

    <div class="settings-section"><h3>DHCP lease ingestion</h3>
      ${chk("set-dhcp-en", "Read DHCP server lease files", e.dhcp_enabled)}
      ${txt("set-dhcp-files", "Lease file paths (comma-separated)", (e.dhcp_lease_files || []).join(", "))}
      <p class="muted-note">dnsmasq-family lease files (dnsmasq, Pi-hole, OpenWrt) readable on this host — e.g. <code>/var/lib/misc/dnsmasq.leases</code> or <code>/etc/pihole/dhcp.leases</code>. Leases sharpen IP↔MAC↔hostname and mark addresses reserved vs dynamic. UniFi reservations are ingested automatically by the UniFi poller. Applies after a restart.</p>
    </div>

    <div class="settings-section"><h3>DNS records ${statusBadge("dns")}</h3>
      ${chk("set-dns-en", "Ingest authoritative name↔IP records", e.dns_enabled)}
      <p class="muted-note">Names devices from your local DNS. Two source kinds — files and/or one DNS-server API. DNS names help name devices; if they disagree with UniFi/rDNS, add a "prefer dns for hostname" rule in Conflicts.</p>
      ${txt("set-dns-files", "Local DNS file paths (comma-separated)", (e.dns_hosts_files || []).join(", "))}
      <p class="muted-note">Hosts-format or Unbound files readable on this host — Pi-hole <code>/etc/pihole/custom.list</code>, dnsmasq addn-hosts, Unbound <code>local-data</code> configs, <code>/etc/hosts</code>. Covers dnsmasq, Unbound, and Pi-hole with no API.</p>
      <div class="field"><label>DNS server API (optional)</label><select id="set-dns-type">
        <option value="" ${!e.dns_server_type ? "selected" : ""}>— none (files only) —</option>
        <option value="adguard" ${e.dns_server_type === "adguard" ? "selected" : ""}>AdGuard Home</option>
        <option value="pihole" ${e.dns_server_type === "pihole" ? "selected" : ""}>Pi-hole (v6)</option>
        <option value="technitium" ${e.dns_server_type === "technitium" ? "selected" : ""}>Technitium</option></select></div>
      ${txt("set-dns-url", "Server URL", e.dns_server_url)}
      ${txt("set-dns-user", "AdGuard user (AdGuard only)", e.dns_server_user)}
      ${secField("set-dns-token", "Password / API token", flags.dns_server_token_set)}
      <p class="muted-note">AdGuard: base URL + admin user/password (pulls DNS rewrites). Pi-hole v6: URL + app password (Settings → Web interface / API → app password). Technitium: URL (e.g. <code>http://dns.lan:5380</code>) + API token (pulls zone A/AAAA records).</p>
      <button class="btn" id="btn-test-dns">Test server</button><span class="test-result" id="tr-dns"></span>
    </div>

    <div class="settings-section"><h3>Discovery &amp; scanning techniques</h3>
      <p class="muted-note">Every technique is on by default — uncheck any you don't want. Passive techniques run only when the sensor is enabled; active techniques only when the active prober is. All scanning is read-only toward the network.</p>
      <h4 class="sub">Passive (capture)</h4>
      <div class="tech-grid">
        ${chk("disc-p-arp", "ARP / NDP <span class='th'>L2 bindings</span>", e.disc_passive_arp)}
        ${chk("disc-p-dhcp", "DHCP <span class='th'>hostnames, fingerprints</span>", e.disc_passive_dhcp)}
        ${chk("disc-p-mdns", "mDNS / Bonjour <span class='th'>names, services</span>", e.disc_passive_mdns)}
        ${chk("disc-p-ssdp", "SSDP / UPnP <span class='th'>device class, OS</span>", e.disc_passive_ssdp)}
        ${chk("disc-p-nb", "NetBIOS <span class='th'>Windows names</span>", e.disc_passive_netbios)}
      </div>
      <h4 class="sub">Active (prober)</h4>
      <div class="tech-grid">
        ${chk("disc-a-icmp", "ICMP echo <span class='th'>liveness</span>", e.disc_active_icmp)}
        ${chk("disc-a-tcp", "TCP connect scan <span class='th'>listed TCP ports</span>", e.disc_active_tcp)}
        ${chk("disc-a-udp", "UDP service scan <span class='th'>listed UDP ports</span>", e.disc_active_udp)}
        ${chk("disc-a-ban", "Service banners <span class='th'>on open ports</span>", e.disc_active_banners)}
        ${chk("disc-a-rdns", "Reverse DNS <span class='th'>PTR names</span>", e.disc_active_reverse_dns)}
        ${chk("disc-a-arp", "ARP-table harvest <span class='th'>MAC↔IP</span>", e.disc_active_arp_table)}
        ${chk("disc-a-snmp", "SNMP <span class='th'>sysName/sysDescr</span>", e.disc_active_snmp)}
        ${chk("disc-a-mdns", "mDNS query <span class='th'>Fire TV · Apple TV · Cast · Ring — service types + model</span>", e.disc_active_mdns)}
        ${chk("disc-a-media", "Media probes <span class='th'>AirPlay :49152 · Cast :8008 — exact model · needs mDNS query on</span>", e.disc_active_media)}
        ${chk("disc-a-ntlm", "Windows identity <span class='th'>NTLM challenge on SMB :445 / RDP :3389 — release + build · no credentials sent</span>", e.disc_active_ntlm)}
        ${chk("disc-a-pve", "Proxmox VE <span class='th'>login page :8006 — hypervisor identity + version · unauthenticated</span>", e.disc_active_proxmox)}
        ${chk("disc-a-esph", "ESPHome <span class='th'>/events — device name + entity set · needs mDNS query on</span>", e.disc_active_esphome)}
        ${chk("disc-a-ident", "Identity without a MAC <span class='th'>SSH host key :22 · self-signed TLS certificate · UPnP UDN — keys routed devices · no credentials sent</span>", e.disc_active_identity !== false)}
        ${chk("disc-a-tcpbeh", "TCP behavioral scan <span class='th'>OS / firewall fingerprint</span>", e.disc_tcp_behavioral)}
        ${chk("disc-a-wake", "Thorough Wake <span class='th'>extra pass for sleepy devices · slower</span>", e.disc_thorough_wake)}
      </div>
    </div>

    <div class="settings-section"><h3>Maintenance</h3>
      ${chk("set-prune-en", "Auto-forget dormant devices", e.forget_dormant_enabled)}
      <div class="field"><label>Forget after (days not seen on the network)</label><input type="number" id="set-prune-days" min="1" value="${e.forget_dormant_days || 30}" style="width:100px"></div>
      <p class="muted-note">When enabled, a device not seen for this many days is automatically forgotten — its history and annotations are deleted, and it returns as a new device only if it reappears. Off by default; applies after a restart. Manual “Forget” is always available per device (card + detail page). Devices that were only ever entered by hand are never auto-pruned.</p>
    </div>

    <div class="settings-section"><h3>Backup &amp; restore</h3>
      <p class="muted-note">A backup is a full snapshot of the database — inventory, settings, users, and history. Secrets stay encrypted with this server's key, so restore to the same server (or copy <code>secret.key</code> from the data dir too).</p>
      <div class="field row">
        <a class="btn" href="/api/backup" download>⤓ Download backup</a>
      </div>
      <div class="field row" style="margin-top:10px">
        <input type="file" id="restore-file" accept=".db,.sqlite,application/octet-stream" style="flex:1">
        <button class="btn danger" id="btn-restore">Restore…</button>
      </div>
      <p class="muted-note">Restoring replaces ALL current data and restarts the server. The replaced database is kept as <code>&lt;db&gt;.prev</code> for one generation.</p>
    </div>

    <div class="settings-section" id="settings-exclusions"><h3>Exclusions</h3>
      <p class="muted-note">Exclusions and suggested decoy exclusions are managed on their own screen, which operators can use too. <a href="#exclusions">Open exclusions</a></p>
    </div>

    <div class="settings-section"><h3>API tokens</h3>
      <p class="muted-note">Named tokens for API consumers (dashboards, documentation generators, inventory sync jobs, scripts). Send as <code>Authorization: Bearer &lt;token&gt;</code> or <code>X-API-Token</code>. Viewer = read-only (recommended). Pin the stable <code>/api/v1</code> base for integrations; the contract is at <a href="/api/openapi.json" target="_blank">/api/openapi.json</a>. Poll <code>/api/v1/events?since=&lt;cursor&gt;</code> to sync just what changed.</p>
      <div id="token-new"></div>
      <div id="token-list">${(tokens || []).map(tokenRow).join("") || `<p class="muted-note">No tokens yet.</p>`}</div>
      <div class="field row" style="margin-top:10px">
        <input type="text" id="tok-name" placeholder="token name (e.g. grafana)" style="flex:1">
        <select id="tok-role"><option value="viewer">viewer (read-only — reporting)</option><option value="operator">operator (curate inventory)</option><option value="admin">admin</option></select>
        <button class="btn" id="btn-add-token">Create token</button>
      </div>
    </div>

    <div class="settings-section"><h3>Audit log</h3>
      ${audit.length ? `<table class="obs"><thead><tr><th>Time</th><th>User</th><th>Action</th><th>Detail</th></tr></thead>
        <tbody>${audit.map((a) => `<tr><td>${fmtTime(a.at)}</td><td>${esc(a.username)}</td><td class="mono">${esc(a.action)}</td><td>${esc(a.detail || "")}</td></tr>`).join("")}</tbody></table>`
        : `<p class="muted-note">No audit entries yet. Settings changes, user management, and restores are recorded here.</p>`}
    </div>

    <div class="settings-section"><h3>Users</h3>
      <p class="muted-note"><b>admin</b> — everything, including this Settings page (which holds your UniFi/Proxmox/DNS credentials), users, API tokens, backup &amp; restore. <b>operator</b> — curates the inventory (rename, tag, merge, resolve conflicts, accept findings, manage exclusions, rescan, forget a device) but never sees Settings or credentials. <b>viewer</b> — read-only, for dashboards and reporting tokens. Bulk Forget is admin-only.</p>
      <div id="user-list">${users.map(userRow).join("")}</div>
      <div class="field row" style="margin-top:10px">
        <input type="text" id="nu-name" placeholder="username" style="flex:1">
        <input type="password" id="nu-pass" placeholder="password (8+)" style="flex:1">
        <select id="nu-role"><option value="viewer">viewer (read-only)</option><option value="operator">operator (no settings/credentials)</option><option value="admin">admin</option></select>
        <button class="btn" id="btn-add-user">Add</button>
      </div>
    </div>

    <div class="settings-section"><h3>Device icons</h3>
      <p class="muted-note">${allIcons.length} icons available (${customIcons.length} custom). Icons auto-assign by vendor/OS/type; override per device on its detail page.</p>
      <div class="icon-grid">${allIcons.map((i) => `<div class="icon-cell" title="${esc(i.id)} (${i.source})"><span class="ic" style="${iconStyle(i.url, "var(--ink)")}"></span>${i.source === "custom" ? `<button class="icon-del" data-icon="${esc(i.id)}">×</button>` : ""}<span class="lbl">${esc(i.id)}</span></div>`).join("")}</div>
      <div class="field row" style="margin-top:10px">
        <input type="text" id="ic-id" placeholder="icon id (e.g. plex)" style="width:160px">
        <input type="text" id="ic-svg" placeholder="paste SVG markup" style="flex:1">
        <button class="btn" id="btn-add-icon">Add icon</button>
      </div>
      <p class="muted-note">SVGs using <code>currentColor</code> match the theme. Sources: simpleicons.org (CC0), tabler.io (MIT).</p>
    </div>

    <div class="settings-section"><h3>Change my password</h3>
      ${secFieldless("pw-cur", "Current password")}${secFieldless("pw-new", "New password (8+)")}
      <button class="btn" id="btn-change-pw">Update password</button><span class="test-result" id="tr-pw"></span>
    </div>

    <button class="primary" id="btn-save-settings">Save settings</button>`;

  wireSettings(canSec);
}

function secFieldless(id, label) {
  return `<div class="field"><label>${label}</label><input type="password" id="${id}"></div>`;
}
function userRow(u) {
  return `<div class="user-row" data-id="${u.id}">
    <span class="grow"><b>${esc(u.username)}</b> <span class="role">${esc(u.role)}</span></span>
    <button class="btn" data-act="pw">Reset pw</button>
    <button class="btn danger" data-act="del">Delete</button></div>`;
}

function tokenRow(t) {
  const used = t.last_used_at && !String(t.last_used_at).startsWith("0001") ? "last used " + fmtTime(t.last_used_at) : "never used";
  return `<div class="token-row" data-id="${t.id}">
    <span class="grow"><b>${esc(t.name)}</b> <span class="role">${esc(t.role)}</span> <span class="muted-note">· ${esc(used)}</span></span>
    <button class="btn danger tok-revoke" data-id="${t.id}">Revoke</button></div>`;
}

function wireTokenRows() {
  for (const b of document.querySelectorAll(".tok-revoke")) {
    b.onclick = async () => {
      if (!confirm("Revoke this token? Anything using it stops working immediately.")) return;
      try { await api("DELETE", "/api/tokens/" + b.dataset.id); b.closest(".token-row").remove(); toast("Revoked"); }
      catch (e) { toast(e.message); }
    };
  }
}

function val(id) { return $(id).value.trim(); }
function checked(id) { return $(id).checked; }
function secInput(id) { const v = $(id).value; return v ? v : undefined; }

function wireSettings(canSec) {
  if ($("btn-restart")) $("btn-restart").onclick = async () => { await post("/api/restart"); toast("Restarting…"); setTimeout(() => location.reload(), 4000); };

  if ($("btn-restore")) $("btn-restore").onclick = async () => {
    const f = $("restore-file").files[0];
    if (!f) { toast("Choose a backup file first"); return; }
    if (!confirm("Restore the database from this file?\n\nThis REPLACES all current data and restarts the server. The current database is kept as <db>.prev for one generation.")) return;
    try {
      const res = await fetch("/api/restore", { method: "POST", body: f, credentials: "same-origin" });
      if (!res.ok) { let m = res.statusText; try { m = (await res.json()).error || m; } catch {} throw new Error(m); }
      toast("Restore staged — server restarting…");
      setTimeout(() => location.reload(), 5000);
    } catch (e) { toast(e.message); }
  };

  $("btn-test-unifi").onclick = () => runTest("/api/test/unifi", "tr-unifi", {
    base_url: val("set-unifi-url"), path_prefix: val("set-unifi-prefix"), site: val("set-unifi-site"),
    verify_tls: checked("set-unifi-verify"), username: $("set-unifi-user").value, password: $("set-unifi-pass").value, api_key: $("set-unifi-key").value,
  });
  for (let i = 0; i < 5; i++) {
    const tb = $(`btn-test-px-${i}`);
    if (tb) tb.onclick = () => runTest("/api/test/proxmox", `tr-px-${i}`, {
      index: i, base_url: val(`set-px-url-${i}`), verify_tls: checked(`set-px-verify-${i}`),
      auth_mode: val(`set-px-auth-${i}`), username: val(`set-px-user-${i}`),
      token: $(`set-px-token-${i}`).value, password: $(`set-px-pass-${i}`).value,
    });
    const as = $(`set-px-auth-${i}`);
    if (as) as.onchange = () => {
      const pw = as.value === "password";
      const tok = document.querySelector(`.px-tok-${i}`), pass = document.querySelector(`.px-pass-${i}`);
      if (tok) tok.style.display = pw ? "none" : "";
      if (pass) pass.style.display = pw ? "" : "none";
    };
  }
  if ($("btn-px-add")) $("btn-px-add").onclick = () => {
    for (const slot of document.querySelectorAll(".px-inst")) {
      if (slot.style.display === "none") { slot.style.display = ""; return; }
    }
    toast("Up to 5 Proxmox instances");
  };
  if ($("btn-test-dns")) $("btn-test-dns").onclick = () => runTest("/api/test/dns", "tr-dns", {
    type: val("set-dns-type"), url: val("set-dns-url"), user: val("set-dns-user"), token: $("set-dns-token").value,
  });
  $("btn-test-snmp").onclick = () => runTest("/api/test/snmp", "tr-snmp", { ip: val("set-snmp-ip"), community: splitList(val("set-snmp-comms"))[0] || "" });
  $("btn-test-fb").onclick = () => runTest("/api/test/fingerbank", "tr-fb", { key: $("set-fb-key").value });
  $("btn-test-alert").onclick = () => runTest("/api/test/alert", "tr-alert", { kind: $("set-al-kind").value, url: $("set-al-url").value });

  $("btn-add-user").onclick = async () => {
    try { await post("/api/users", { username: val("nu-name"), password: $("nu-pass").value, role: $("nu-role").value }); toast("User added"); openSettings(); }
    catch (e) { toast(e.message); }
  };
  for (const row of document.querySelectorAll(".user-row")) {
    const id = row.dataset.id;
    row.querySelector('[data-act=del]').onclick = async () => {
      if (!confirm("Delete this user?")) return;
      try { await api("DELETE", "/api/users/" + id); openSettings(); } catch (e) { toast(e.message); }
    };
    row.querySelector('[data-act=pw]').onclick = async () => {
      const pw = prompt("New password (8+ chars):"); if (!pw) return;
      const name = row.querySelector("b").textContent, role = row.querySelector(".role").textContent;
      try { await api("PUT", "/api/users/" + id, { username: name, role, password: pw }); toast("Password reset"); } catch (e) { toast(e.message); }
    };
  }

  if ($("btn-add-token")) $("btn-add-token").onclick = async () => {
    const name = val("tok-name");
    if (!name) { toast("Name the token first"); return; }
    try {
      const r = await post("/api/tokens", { name, role: $("tok-role").value });
      $("token-new").innerHTML = `<div class="restart-banner warn"><span>New token <b>${esc(r.name)}</b> — copy it now, it won't be shown again:</span>
        <code class="tok-secret">${esc(r.token)}</code><button class="btn" id="tok-copy">Copy</button></div>`;
      $("tok-copy").onclick = () => { navigator.clipboard?.writeText(r.token); toast("Copied"); };
      const list = $("token-list");
      // re-fetch the list without wiping the just-shown secret
      const toks = await getJSON("/api/tokens").catch(() => []);
      list.innerHTML = (toks || []).map(tokenRow).join("") || `<p class="muted-note">No tokens yet.</p>`;
      wireTokenRows();
      $("tok-name").value = "";
    } catch (e) { toast(e.message); }
  };
  wireTokenRows();

  $("btn-add-icon").onclick = async () => {
    try { await post("/api/icons", { id: val("ic-id"), svg: $("ic-svg").value }); toast("Icon added"); openSettings(); }
    catch (e) { toast(e.message); }
  };
  for (const b of document.querySelectorAll(".icon-del")) {
    b.onclick = async () => { try { await api("DELETE", "/api/icons/" + b.dataset.icon); openSettings(); } catch (e) { toast(e.message); } };
  }

  $("btn-change-pw").onclick = async () => {
    try { await post("/api/me/password", { current: $("pw-cur").value, new: $("pw-new").value }); setText("tr-pw", "updated", true); }
    catch (e) { setText("tr-pw", e.message, false); }
  };

  $("btn-save-settings").onclick = async () => {
    const editable = {
      api_listen_addr: val("set-listen"), tls_enabled: checked("set-tls"),
      unifi_enabled: checked("set-unifi-en"), unifi_base_url: val("set-unifi-url"), unifi_path_prefix: val("set-unifi-prefix"),
      unifi_site: val("set-unifi-site"), unifi_verify_tls: checked("set-unifi-verify"),
      proxmox_enabled: checked("set-px-en"),
      // Positional: per-instance secrets are stored by SLOT index, and app.go
      // reads Secrets[i] by instance index — so instance[i] MUST stay aligned to
      // slot i. Never compact interior gaps (that would shift a later instance
      // onto an earlier instance's stored token). Trim only trailing empties.
      proxmox_instances: (() => {
        const a = [0, 1, 2, 3, 4].map((i) => ({
          name: val(`set-px-name-${i}`), base_url: val(`set-px-url-${i}`), verify_tls: checked(`set-px-verify-${i}`),
          auth_mode: val(`set-px-auth-${i}`) || "token", username: val(`set-px-user-${i}`),
        }));
        let n = a.length;
        while (n > 0 && !a[n - 1].base_url) n--;
        return a.slice(0, n);
      })(),
      fingerbank_enabled: checked("set-fb-en"), fingerbank_mode: $("set-fb-mode").value,
      active_probe_enabled: checked("set-ap-en"),
      active_probe_subnets: splitList(val("set-ap-subnets")),
      active_probe_tcp_ports: splitList(val("set-ap-ports")).map(Number).filter((n) => n > 0),
      active_probe_udp_ports: splitList(val("set-ap-uports")).map(Number).filter((n) => n > 0),
      active_probe_icmp: checked("disc-a-icmp"), active_probe_interface: val("set-ap-iface"),
      snmp_communities: splitList(val("set-snmp-comms")),
      disc_passive_arp: checked("disc-p-arp"), disc_passive_dhcp: checked("disc-p-dhcp"),
      disc_passive_mdns: checked("disc-p-mdns"), disc_passive_ssdp: checked("disc-p-ssdp"),
      disc_passive_netbios: checked("disc-p-nb"),
      disc_active_icmp: checked("disc-a-icmp"), disc_active_tcp: checked("disc-a-tcp"),
      disc_active_udp: checked("disc-a-udp"),
      disc_active_banners: checked("disc-a-ban"), disc_active_reverse_dns: checked("disc-a-rdns"),
      disc_active_arp_table: checked("disc-a-arp"), disc_active_snmp: checked("disc-a-snmp"),
      disc_active_mdns: checked("disc-a-mdns"), disc_active_media: checked("disc-a-media"),
      disc_active_ntlm: checked("disc-a-ntlm"), disc_active_proxmox: checked("disc-a-pve"),
      disc_active_esphome: checked("disc-a-esph"), disc_active_identity: checked("disc-a-ident"),
      disc_tcp_behavioral: checked("disc-a-tcpbeh"), disc_thorough_wake: checked("disc-a-wake"),
      alerts_enabled: checked("set-al-en"), alerts_kind: $("set-al-kind").value,
      alert_new_device: checked("set-al-new"), alert_offline: checked("set-al-off"),
      alert_online: checked("set-al-on"), alert_ip_changed: checked("set-al-ip"), alert_conflict: checked("set-al-cf"),
      alert_risky_service: checked("set-al-risk"),
      forget_dormant_enabled: checked("set-prune-en"), forget_dormant_days: +val("set-prune-days") || 30,
      dhcp_enabled: checked("set-dhcp-en"), dhcp_lease_files: splitList(val("set-dhcp-files")),
      dns_enabled: checked("set-dns-en"), dns_hosts_files: splitList(val("set-dns-files")),
      dns_server_type: val("set-dns-type"), dns_server_url: val("set-dns-url"), dns_server_user: val("set-dns-user"),
    };
    const secrets = {};
    if (canSec) {
      const add = (k, id) => { const v = secInput(id); if (v !== undefined) secrets[k] = v; };
      add("unifi_username", "set-unifi-user"); add("unifi_password", "set-unifi-pass"); add("unifi_api_key", "set-unifi-key");
      const pxTokens = [], pxPasswords = [];
      let anyTok = false, anyPass = false;
      for (let i = 0; i < 5; i++) {
        const t = secInput(`set-px-token-${i}`); pxTokens[i] = t === undefined ? null : t; if (t !== undefined) anyTok = true;
        const p = secInput(`set-px-pass-${i}`); pxPasswords[i] = p === undefined ? null : p; if (p !== undefined) anyPass = true;
      }
      if (anyTok) secrets.proxmox_tokens = pxTokens;
      if (anyPass) secrets.proxmox_passwords = pxPasswords;
      add("dns_server_token", "set-dns-token");
      add("fingerbank_key", "set-fb-key"); add("alert_url", "set-al-url");
    }
    try { await api("PUT", "/api/settings", { editable, secrets }); toast("Saved — restart to apply"); openSettings(); }
    catch (e) { toast(e.message); }
  };
}

async function runTest(path, resultId, body) {
  setText(resultId, "testing…", null);
  try { const r = await post(path, body); setText(resultId, r.ok ? r.detail : r.error, r.ok); }
  catch (e) { setText(resultId, e.message, false); }
}
function setText(id, text, ok) {
  const el = $(id); el.textContent = text;
  el.className = "test-result" + (ok === true ? " ok" : ok === false ? " err" : "");
}
const splitList = (s) => s.split(",").map((x) => x.trim()).filter(Boolean);

// ── networks: the rail, the mosaic floor and the list (design §3, §5) ───────
// The rail shows every IPv4 network as a thumbnail with its counts. The floor
// shows the chosen network as a mosaic or as a list of the same addresses;
// both share one selection, which the panel beside the floor describes.
const MOS = window.TesseraMosaic;
const net = {
  subnets: [],       // IPv4 networks, in address order
  maps: new Map(),   // cidr → map, for the rail
  cidr: "",          // the network on the floor
  map: null,         // the floor's map (the beds on screen)
  bed: 0,            // first bed on screen, for networks wider than /22
  floor: "mosaic",   // or "list"
  selected: "",      // the selected address, shared by mosaic and list
  focus: 0,          // the tile in the tab order
  list: { q: "", family: "", show: "in-use", sort: "ip", dir: 1 },
  railSig: "", floorSig: "",
};

const mapURL = (cidr, bed) => `/api/subnet/${encodeURIComponent(cidr)}/map` + (bed ? `?bed=${bed}` : "");
const prefixBits = (cidr) => Number(String(cidr).split("/")[1] || 32);
const plural = (n, one, many) => `${n.toLocaleString()} ${n === 1 ? one : many}`;

async function loadRail() {
  const all = await getJSON("/api/subnets");
  const seen = new Set();
  const subnets = (all || []).filter((s) => {
    if (!s.cidr || s.cidr.includes(":") || seen.has(s.cidr)) return false; // IPv6 is not mapped in 2.0
    seen.add(s.cidr);
    return true;
  });
  subnets.sort((a, b) => MOS.ipNum(a.cidr.split("/")[0]) - MOS.ipNum(b.cidr.split("/")[0]) || prefixBits(a.cidr) - prefixBits(b.cidr));
  const maps = await Promise.all(subnets.map((s) => getJSON(mapURL(s.cidr)).catch(() => null)));
  const sig = JSON.stringify([subnets, maps]);
  net.subnets = subnets;
  net.maps = new Map(subnets.map((s, i) => [s.cidr, maps[i]]));
  if (sig !== net.railSig) { net.railSig = sig; renderRail(); }
}

function railMeta(m) {
  if (!m) return "Couldn't load";
  const c = m.counts;
  return `${c.in_use.toLocaleString()} in use` + (c.conflicts ? `, ${c.conflicts.toLocaleString()} disagree` : "");
}

function renderRail() {
  const ul = $("rail-nets");
  if (!net.subnets.length) { ul.innerHTML = `<li><p class="rail-empty">No networks yet.</p></li>`; return; }
  const here = currentView === "network";
  ul.innerHTML = net.subnets.map((s) => {
    const m = net.maps.get(s.cidr);
    return `<li><button type="button" class="net" data-cidr="${esc(s.cidr)}" aria-current="${here && s.cidr === net.cidr}">` +
      `${MOS.thumbHTML(m)}<span><b>${esc(s.name || s.cidr)}</b><small>${s.name ? esc(s.cidr) + ", " : ""}${esc(railMeta(m))}</small></span></button></li>`;
  }).join("");
  for (const b of ul.querySelectorAll(".net")) b.onclick = () => selectNetwork(b.dataset.cidr);
}

function selectNetwork(cidr) {
  location.hash = "#network?net=" + encodeURIComponent(cidr);
}

function syncNetHash() {
  const p = new URLSearchParams();
  if (net.cidr) p.set("net", net.cidr);
  if (net.floor === "list") p.set("view", "list");
  if (net.bed) p.set("bed", String(net.bed));
  if (net.selected) p.set("ip", net.selected);
  history.replaceState(null, "", "#network" + (p.toString() ? "?" + p.toString() : ""));
}

// bedOf returns which /24 bed of the network an address falls in.
function bedOf(cidr, ip) {
  return Math.max(0, Math.floor((MOS.ipNum(ip) - MOS.ipNum(cidr.split("/")[0])) / 256));
}

async function openNetwork(params) {
  try { await loadRail(); } catch (e) { toast("Couldn't load networks: " + e.message); }
  const want = params.get("net") || "";
  const known = (c) => net.subnets.some((s) => s.cidr === c);
  const cidr = known(want) ? want : known(net.cidr) ? net.cidr : (net.subnets[0] || {}).cidr || "";
  if (cidr !== net.cidr) { net.cidr = cidr; net.focus = -1; net.selected = ""; }
  net.floor = params.get("view") === "list" ? "list" : "mosaic";
  if (params.get("ip")) net.selected = params.get("ip");
  net.bed = Number(params.get("bed")) || 0;
  if (cidr && net.selected && prefixBits(cidr) < 22) net.bed = bedOf(cidr, net.selected);
  renderRail();
  net.floorSig = "";
  await loadFloor(false);
}

// refreshNetwork runs on the inventory refresh. It redraws only what changed,
// and keeps keyboard focus where it was.
async function refreshNetwork() {
  try { await loadRail(); } catch { return; }
  await loadFloor(true);
}

async function loadFloor(quiet) {
  if (!net.cidr) { renderEmptyFloor(); return; }
  let m;
  try { m = await getJSON(mapURL(net.cidr, net.bed)); } catch (e) {
    if (quiet) return;
    $("net-title").textContent = net.cidr;
    $("net-meta").textContent = "Couldn't load this network: " + e.message;
    $("floor-body").innerHTML = "";
    return;
  }
  const sig = JSON.stringify(m);
  if (quiet && sig === net.floorSig) return;
  net.floorSig = sig;
  net.map = m;
  renderFloor(quiet);
}

function renderEmptyFloor() {
  $("net-title").textContent = "Networks";
  $("net-meta").textContent = "No networks yet. Tessera adds one when the controller reports it, or you can add one by hand.";
  $("net-views").classList.add("hidden");
  $("bed-index").classList.add("hidden");
  $("floor-legend").classList.add("hidden");
  $("selection").classList.add("hidden");
  $("floor-body").innerHTML = me && me.can_edit ? `<button type="button" class="button primary" id="net-add">Add a network</button>` : "";
  if ($("net-add")) $("net-add").onclick = openCreateSubnet;
}

function netSentence(m) {
  const sn = m.subnet, c = m.counts;
  let s = (sn.name ? sn.cidr : "This network") + (sn.vlan_id != null ? ` on VLAN ${sn.vlan_id}` : "") +
    `. ${c.in_use.toLocaleString()} of ${plural(c.usable, "address", "addresses")} in use` +
    (c.kept_out ? `, ${c.kept_out.toLocaleString()} kept out of probing.` : ".");
  if (c.conflicts) s += ` Sources disagree about ${plural(c.conflicts, "device", "devices")}.`;
  return s;
}

// renderFloor draws the chosen network. quiet is a background refresh: keep
// the floor's focus and any list filter the operator is typing into.
function renderFloor(quiet) {
  const m = net.map;
  $("net-title").textContent = m.subnet.name || m.subnet.cidr;
  $("net-meta").textContent = netSentence(m);
  $("net-views").classList.remove("hidden");
  for (const b of $("net-views").querySelectorAll("button")) {
    b.setAttribute("aria-pressed", String(b.dataset.floor === net.floor));
    b.onclick = () => switchFloor(b.dataset.floor);
  }
  renderBedIndex();
  const active = document.activeElement;
  const hadFocus = quiet && active && $("floor-body").contains(active) ? active.id || active.dataset.ip || "" : "";
  if (net.floor === "list") renderListView(quiet); else renderMosaic();
  if (hadFocus) {
    const back = document.getElementById(hadFocus) || $("floor-body").querySelector(`[data-ip="${CSS.escape(hadFocus)}"]`);
    if (back) back.focus({ preventScroll: true });
  }
  renderLegend();
  renderSelection(quiet);
}

function renderBedIndex() {
  const m = net.map, box = $("bed-index");
  if (m.beds <= m.bed_count) { box.classList.add("hidden"); box.innerHTML = ""; return; }
  box.classList.remove("hidden");
  const intro = `<p>This network spans ${m.beds} beds of 256 addresses. Choose one to lay it out.</p>`;
  if (m.beds <= 16) {
    box.innerHTML = intro + `<ol>${m.bed_summary.map((b) =>
      `<li><button type="button" data-bed="${b.index}" aria-current="${b.index === m.bed_first}">${esc(b.cidr)}<small>${b.in_use.toLocaleString()} in use</small></button></li>`).join("")}</ol>`;
    for (const b of box.querySelectorAll("button")) b.onclick = () => openBed(Number(b.dataset.bed));
  } else {
    box.innerHTML = intro + `<div class="control"><label for="bed-pick">Bed</label><select id="bed-pick" class="select">${m.bed_summary.map((b) =>
      `<option value="${b.index}"${b.index === m.bed_first ? " selected" : ""}>${esc(b.cidr)}, ${b.in_use.toLocaleString()} in use</option>`).join("")}</select></div>`;
    $("bed-pick").onchange = (e) => openBed(Number(e.target.value));
  }
}

async function openBed(i) {
  net.bed = i;
  net.focus = -1;
  syncNetHash();
  net.floorSig = "";
  await loadFloor(false);
}

function switchFloor(which) {
  if (which === net.floor) return;
  net.floor = which;
  net.focus = -1; // the mosaic's tab stop lands on the selected address
  syncNetHash();
  renderFloor(false);
  // Carry focus to the same address in the other view.
  if (which === "mosaic") {
    const t = $("floor-body").querySelector('.tile[tabindex="0"]');
    if (t) t.focus();
  } else {
    const p = net.selected && $("floor-body").querySelector(`.pick[data-ip="${CSS.escape(net.selected)}"]`);
    (p || $("list-q")).focus();
  }
}

// ── the mosaic ──
function gridLabel(m) {
  const where = m.bed_count < m.beds ? m.bed_summary[m.bed_first].cidr : m.subnet.cidr;
  return `${m.subnet.name ? m.subnet.name + ", " : ""}${where}, address map`;
}

function renderMosaic() {
  const m = net.map, entries = m.entries;
  const sel = entries.findIndex((e) => e.ip === net.selected);
  if (net.focus < 0 || net.focus >= entries.length) {
    net.focus = sel >= 0 ? sel : Math.max(0, entries.findIndex((e) => MOS.inUse(e)));
  }
  // At phone width a full row of touch-sized tiles is wider than the screen;
  // the hint shows only there (shell.css), and focus scrolls the bed itself.
  $("floor-body").innerHTML = MOS.bedHTML(entries, { focus: net.focus, selected: net.selected, multiBed: m.beds > 1, label: gridLabel(m) }) +
    `<p class="scroll-hint" aria-hidden="true">Scroll sideways for the rest of each row.</p>`;
  const grid = $("floor-body").querySelector(".bed");
  const cols = Math.min(16, entries.length || 16);
  grid.addEventListener("keydown", (ev) => {
    const t = ev.target.closest(".tile");
    if (!t) return;
    const i = Number(t.dataset.i);
    if (ev.key === "Enter" || ev.key === " ") { ev.preventDefault(); activateTile(i, ev.key === "Enter"); return; }
    const j = MOS.nextIndex(i, ev.key, entries.length, cols, ev.ctrlKey || ev.metaKey);
    if (j === null) return;
    ev.preventDefault();
    hideTip();
    focusTile(j);
  });
  grid.addEventListener("click", (ev) => {
    const t = ev.target.closest(".tile");
    if (!t) return;
    focusTile(Number(t.dataset.i));
    selectAddress(entries[Number(t.dataset.i)].ip);
  });
  grid.addEventListener("dblclick", (ev) => {
    const t = ev.target.closest(".tile");
    const e = t && entries[Number(t.dataset.i)];
    if (e && e.stable_id) openHost(e.stable_id);
  });
  // Pointer events, not mouse events: a tap also fires a compatibility
  // mouseover, which raised a tooltip nothing would take down.
  grid.addEventListener("pointerover", (ev) => {
    const t = ev.target.closest(".tile");
    if (t && MOS.showsTip(ev.pointerType)) showTip(t, entries[Number(t.dataset.i)]); else hideTip();
  });
  grid.addEventListener("pointerleave", hideTip);
}

function focusTile(j) {
  const grid = $("floor-body").querySelector(".bed");
  if (!grid) return;
  const old = grid.querySelector('.tile[tabindex="0"]');
  if (old) old.tabIndex = -1;
  const t = $("tile-" + j);
  if (!t) return;
  t.tabIndex = 0;
  t.focus();
  net.focus = j;
}

// activateTile: Enter or Space chooses the tile; Enter on the tile already
// chosen opens the device behind it.
function activateTile(i, enter) {
  const e = net.map.entries[i];
  if (!e) return;
  if (enter && e.ip === net.selected && e.stable_id) { openHost(e.stable_id); return; }
  selectAddress(e.ip);
}

// selectAddress is the one selection both views share.
function selectAddress(ip) {
  net.selected = ip;
  for (const el of $("floor-body").querySelectorAll('[aria-selected="true"]')) el.setAttribute("aria-selected", "false");
  const i = net.map.entries.findIndex((e) => e.ip === ip);
  if (i >= 0 && $("tile-" + i)) $("tile-" + i).setAttribute("aria-selected", "true");
  for (const tr of $("floor-body").querySelectorAll(`tr[data-ip="${CSS.escape(ip)}"]`)) tr.setAttribute("aria-selected", "true");
  for (const b of $("floor-body").querySelectorAll(".pick")) b.setAttribute("aria-pressed", String(b.dataset.ip === ip));
  syncNetHash();
  renderSelection();
}

function tipText(e) {
  if (!MOS.inUse(e)) return MOS.tileLabel(e).split(", ").join("\n");
  const fam = MOS.FAMILY_LABEL[e.family || "unknown"];
  const lines = [e.ip, e.family ? e.name || fam : "Hidden device", e.model || e.device_class || "", MOS.flagWords(e).join(", ")];
  return lines.filter(Boolean).join("\n");
}

function showTip(el, e) {
  if (!e) return;
  const tip = $("tip");
  tip.textContent = tipText(e);
  tip.classList.remove("hidden");
  const r = el.getBoundingClientRect();
  tip.style.left = Math.min(r.right + 8, window.innerWidth - 290) + "px";
  tip.style.top = Math.max(8, r.top) + "px";
}
function hideTip() { const t = $("tip"); if (t) t.classList.add("hidden"); }

const LEGEND_STATES = [
  ["tile f-compute stale", "Not seen lately"],
  ["tile f-compute reserved", "Reserved"],
  ["tile free", "Free"],
  ["tile free excluded", "Free, kept out of probing"],
  ["tile free netedge", "Network and broadcast"],
  ["tile f-things excluded", "Kept out of probing"],
  ["tile f-unknown excluded", "Hidden device"],
  ["tile f-infra conflict", "Sources disagree about what it is"],
  ["tile f-personal new", "New"],
  ["tile f-decoy decoy excluded", "Decoy"],
];

function renderLegend() {
  const L = $("floor-legend");
  L.classList.toggle("hidden", net.floor !== "mosaic");
  if (L.innerHTML) return;
  const item = (cls, label) => `<li><span class="${cls}" aria-hidden="true"></span>${esc(label)}</li>`;
  L.innerHTML = MOS.FAMILIES.filter(([k]) => k !== "decoy").map(([k, label]) => item("tile f-" + k, label)).join("") +
    LEGEND_STATES.map(([c, l]) => item(c, l)).join("");
}

// ── the list ──
const LIST_COLS = [
  ["ip", "Address"], ["name", "Name"], ["kind", "Kind"],
  ["state", "State"], ["vendor", "Vendor"], ["mac", "MAC"], ["seen", "Last seen"],
];
const SHOW_CHOICES = [
  ["in-use", "In use"], ["all", "All addresses"], ["free", "Free"],
  ["kept-out", "Kept out of probing"], ["conflict", "Sources disagree"], ["new", "New"],
];

function renderListView(quiet) {
  const L = net.list;
  if (!quiet || !$("list-rows")) {
    $("floor-body").innerHTML = `
      <div class="list-tools" role="search" aria-label="Filter addresses">
        <div class="control"><label for="list-q">Find</label><input id="list-q" class="input" type="search" autocomplete="off" placeholder="Address, name, kind, vendor or MAC" value="${esc(L.q)}"></div>
        <div class="control"><label for="list-family">Family</label><select id="list-family" class="select"><option value="">All families</option>${MOS.FAMILIES.map(([k, l]) =>
          `<option value="${k}"${L.family === k ? " selected" : ""}>${esc(l)}</option>`).join("")}</select></div>
        <div class="control"><label for="list-show">Show</label><select id="list-show" class="select">${SHOW_CHOICES.map(([k, l]) =>
          `<option value="${k}"${L.show === k ? " selected" : ""}>${esc(l)}</option>`).join("")}</select></div>
      </div>
      <p id="list-count" class="list-count" aria-live="polite"></p>
      <div id="list-rows" class="table-scroll"></div>`;
    let timer = null;
    $("list-q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { L.q = e.target.value; renderListRows(); }, 120); };
    $("list-family").onchange = (e) => { L.family = e.target.value; renderListRows(); };
    $("list-show").onchange = (e) => { L.show = e.target.value; renderListRows(); };
  }
  renderListRows();
}

function renderListRows() {
  const L = net.list, all = net.map.entries;
  const rows = MOS.sortEntries(MOS.filterEntries(all, L), L.sort, L.dir);
  const total = all.filter((e) => e.state !== "network" && e.state !== "broadcast").length;
  $("list-count").textContent = `Showing ${plural(rows.length, "address", "addresses")} of ${total.toLocaleString()}.`;
  const head = LIST_COLS.map(([k, label]) => {
    const sort = L.sort === k ? ` aria-sort="${L.dir > 0 ? "ascending" : "descending"}"` : "";
    return `<th scope="col"${sort}><button type="button" data-sort="${k}">${label}</button></th>`;
  }).join("") + `<th scope="col">Marks</th>`;
  // Kind carries the family's tile beside the class; the family filter and
  // the family's name (for an unclassified device) say the rest in words.
  const kind = (e) => e.family
    ? `<span class="fam"><span class="${MOS.tileClass({ ...e, state: "active", flags: [] })}" aria-hidden="true"></span>${esc(e.device_class || MOS.FAMILY_LABEL[e.family])}</span>` +
      (e.model ? `<span class="model">${esc(e.model)}</span>` : "")
    : "";
  const body = rows.map((e) => {
    const sel = e.ip === net.selected;
    const name = e.family ? e.name || "" : MOS.inUse(e) ? "Hidden device" : "";
    return `<tr data-ip="${esc(e.ip)}" aria-selected="${sel}">
      <td><button type="button" class="pick" data-ip="${esc(e.ip)}" aria-pressed="${sel}">${esc(e.ip)}</button></td>
      <td>${esc(name)}</td><td>${kind(e)}</td>
      <td class="nowrap">${esc(MOS.STATE_LABEL[e.state] || e.state)}</td>
      <td>${esc(e.vendor || "")}</td><td class="nowrap">${esc(e.mac || "")}</td><td>${e.last_seen ? esc(fmtTime(e.last_seen)) : ""}</td>
      <td class="marks">${esc(MOS.flagWords(e).join(", "))}</td></tr>`;
  }).join("");
  $("list-rows").innerHTML = rows.length
    ? `<table class="addr-list"><caption class="sr-only">Addresses in ${esc(net.map.subnet.cidr)}</caption><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table>`
    : `<p class="empty">No addresses match. Clear the search or choose another filter.</p>`;
  for (const b of $("list-rows").querySelectorAll("th button")) {
    b.onclick = () => {
      if (L.sort === b.dataset.sort) L.dir = -L.dir; else { L.sort = b.dataset.sort; L.dir = 1; }
      renderListRows();
      $("list-rows").querySelector(`th button[data-sort="${L.sort}"]`).focus();
    };
  }
  for (const b of $("list-rows").querySelectorAll(".pick")) b.onclick = () => selectAddress(b.dataset.ip);
  for (const tr of $("list-rows").querySelectorAll("tbody tr")) {
    tr.ondblclick = () => {
      const e = net.map.entries.find((x) => x.ip === tr.dataset.ip);
      if (e && e.stable_id) openHost(e.stable_id);
    };
  }
}

// ── the selection ──
// inLedger leaves out the disagreement notes, which the ledger states in full.
function selectionNotes(e, inLedger) {
  const notes = [];
  if (MOS.inUse(e) && (e.flags || []).includes("hidden") && !e.family) {
    notes.push(`<p class="note">A hidden exclusion covers the device at this address, so Tessera does not show it here. The address stays in use so it is not offered again.</p>`);
    return notes;
  }
  const f = new Set(e.flags || []);
  if (inLedger) { f.delete("identity-conflict"); f.delete("conflict"); }
  if (f.has("identity-conflict")) notes.push(`<p class="finding"><b>Sources disagree about what it is</b>Two sources give different answers about its kind, model, vendor or operating system. Open it to see both.</p>`);
  else if (f.has("conflict")) notes.push(`<p class="note">Sources disagree about a detail of this device, such as its name. Open it to see both answers.</p>`);
  const see = ` <a href="#exclusions?q=${encodeURIComponent(e.ip)}">See the exclusions</a>`;
  if (f.has("decoy")) notes.push(`<p class="note">A decoy: nothing legitimate connects to it, so Tessera never probes it.${see}</p>`);
  else if (f.has("no-probe")) notes.push(`<p class="note">${KO.reachLabel("no-probe")}: Tessera sends nothing to this address.${see}</p>`);
  if (f.has("no-alert") && !f.has("decoy")) notes.push(`<p class="note">${KO.reachLabel("no-alert")}: Tessera records this device but never alerts on it.</p>`);
  if (f.has("hidden")) notes.push(`<p class="note">${KO.reachLabel("hidden")}: left out of lists and exports for viewers.</p>`);
  if (f.has("new")) notes.push(`<p class="note">New: first seen in the last seven days and not yet marked as expected.</p>`);
  return notes;
}

// renderSelection fills the floor's right column. For a device it is the
// device's ledger (design §5, §6): the address summary shows at once, and the
// claims replace it when the host read arrives. A quiet redraw (the 15-second
// poll) leaves the column alone while focus is inside it.
let selLedgerReq = 0;
function renderSelection(quiet) {
  const el = $("selection");
  el.classList.remove("hidden");
  const e = net.map && net.map.entries.find((x) => x.ip === net.selected);
  if (quiet && e && el.contains(document.activeElement)) return;
  selLedgerReq++;
  if (!e) {
    delete el.dataset.ledger;
    el.classList.remove("ledger");
    el.innerHTML = `<h2 id="sel-title" class="sr-only">Selected address</h2><p class="note">Choose a tile to see what is at that address. In the mosaic, arrow keys move across the bed and Enter or Space chooses a tile.</p>`;
    return;
  }
  const hasLedger = MOS.inUse(e) && e.family && e.stable_id;
  if (hasLedger && quiet && el.dataset.ledger === e.stable_id + " " + e.ip) {
    showSelectionLedger(e, true);
    return;
  }
  delete el.dataset.ledger;
  el.classList.remove("ledger");
  const inUse = MOS.inUse(e);
  const title = !inUse ? (e.state === "free" ? "Free address" : MOS.STATE_LABEL[e.state].replace(/^./, (c) => c.toUpperCase()))
    : !e.family ? "Hidden device"
    : e.name || (e.family === "unknown" ? "Not yet identified" : "Unnamed device");
  const what = inUse && e.family
    ? `<p class="what"><span class="${MOS.tileClass(e)}" aria-hidden="true"></span><span class="what-text">${esc(MOS.FAMILY_LABEL[e.family])}${e.device_class && e.device_class.toLowerCase() !== MOS.FAMILY_LABEL[e.family].toLowerCase() ? ", " + esc(e.device_class) : ""}</span></p>`
    : "";
  const row = (k, v) => (v ? `<tr><th scope="row">${k}</th><td><span class="val">${esc(v)}</span></td></tr>` : "");
  const claims = inUse && e.family
    ? `<table class="claims">${row("Model", e.model)}${row("Vendor", e.vendor)}${row("MAC", e.mac)}${row("State", MOS.STATE_LABEL[e.state])}${row("Last seen", e.last_seen ? fmtTime(e.last_seen) : "")}</table>`
    : "";
  const notes = selectionNotes(e).join("");
  const open = e.stable_id ? `<div class="actions"><button type="button" class="button primary" id="sel-open">Open device</button></div>` : "";
  el.innerHTML = `<p class="addr">${esc(e.ip)}</p><h2 id="sel-title">${esc(title)}</h2>${what}${notes}${claims}${open}`;
  if ($("sel-open")) $("sel-open").onclick = () => openHost(e.stable_id);
  if (hasLedger) showSelectionLedger(e, false);
}

// showSelectionLedger swaps the address summary for the device's claims. A
// later selection wins over an earlier answer still in flight; if the read
// fails, the summary stays.
async function showSelectionLedger(e, quiet) {
  const req = selLedgerReq;
  let d;
  try { d = await getJSON("/api/host?id=" + encodeURIComponent(e.stable_id)); } catch { return; }
  const el = $("selection");
  if (req !== selLedgerReq || net.selected !== e.ip) return;
  if (quiet && el.contains(document.activeElement)) return;
  const hadFocus = el.contains(document.activeElement) ? document.activeElement.id : "";
  el.innerHTML = LEDGER.render(d, {
    mode: "aside", titleId: "sel-title", canEdit: me.can_edit, address: e.ip,
    extra: selectionNotes(e, true).join(""),
    footer: `<div class="actions"><button type="button" class="button primary" id="sel-open">Open the full ledger</button></div>`,
  });
  el.dataset.ledger = e.stable_id + " " + e.ip;
  el.classList.add("ledger");
  $("sel-open").onclick = () => openHost(e.stable_id);
  if (hadFocus && document.getElementById(hadFocus)) document.getElementById(hadFocus).focus();
}

// ── panels / chrome ──────────────────────────────────────────────────────────

// The detail panel is a modal dialog: opening it moves focus in, Tab stays
// inside, Escape closes it, and closing returns focus to whatever opened it
// (a tile, a list row, a button), found again by id if a refresh redrew it.
const FOCUS = window.TesseraFocus;
let panelOpener = null;
const panelOpen = () => !$("detail").classList.contains("hidden");
function openPanel(id) {
  const p = $(id);
  const wasOpen = panelOpen();
  if (!wasOpen) panelOpener = FOCUS.remember(document.activeElement, document.body);
  p.classList.remove("hidden"); $("overlay").classList.remove("hidden");
  if (!wasOpen || !p.contains(document.activeElement)) $("detail-close").focus();
}
function closePanels() {
  const wasOpen = panelOpen();
  $("detail").classList.add("hidden"); $("overlay").classList.add("hidden");
  // The ledger names the dialog by its title; other panels use the default.
  $("detail").removeAttribute("aria-labelledby");
  $("detail-body").className = "";
  if (!wasOpen || !panelOpener) return;
  const o = panelOpener; panelOpener = null;
  FOCUS.restore(o, (id) => document.getElementById(id), null);
}
$("detail").addEventListener("keydown", (e) => {
  if (e.key === "Escape") { e.preventDefault(); e.stopPropagation(); closePanels(); return; }
  if (e.key !== "Tab") return;
  const f = [...$("detail").querySelectorAll('a[href], button, input, select, textarea, [tabindex]:not([tabindex="-1"])')]
    .filter((x) => !x.disabled && x.offsetParent !== null);
  if (!f.length) return;
  const first = f[0], last = f[f.length - 1];
  if (e.shiftKey && (document.activeElement === first || !$("detail").contains(document.activeElement))) { e.preventDefault(); last.focus(); }
  else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
});
// toast shows a short result and announces it through #page-live, a live
// region that is always on the page (a node inserted with its text already in
// it is not reliably read). With the device dialog open, its own region
// (#ledger-live) speaks instead, since a modal hides the rest of the page.
function toast(msg) {
  const t = document.createElement("div"); t.className = "toast"; t.textContent = msg; t.setAttribute("aria-hidden", "true");
  document.body.appendChild(t); setTimeout(() => t.remove(), 2200);
  if (panelOpen()) return;
  const live = $("page-live");
  live.textContent = "";
  setTimeout(() => { live.textContent = msg; }, 50);
}

$("detail-close").onclick = closePanels;
$("overlay").onclick = closePanels;

// ── changes: the top bar's sentence and the changes view (design §5, U4) ────
// The sentence counts what changed since the user last looked; the view
// lists it, grouped. Opening the view is what marks the changes seen, on the
// server, so the sentence follows the user between browsers.
const CHG = window.TesseraChanges;
const chg = { range: "last", sum: null, seq: 0, focusRange: false };

const fmtLooked = (iso) => {
  const d = new Date(iso);
  if (isNaN(d)) return "";
  return `on ${d.toLocaleDateString(undefined, { month: "short", day: "numeric" })} at ${d.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}`;
};

async function refreshSince() {
  let sum;
  try { sum = await getJSON("/api/events/summary?since=last&limit=0"); } catch { return; }
  $("since").innerHTML = CHG.sentenceHTML(sum);
  $("rc-changes").textContent = sum.total ? sum.total.toLocaleString() : "";
}

function chgSummaryURL(range) {
  return `/api/events/summary?since=${encodeURIComponent(range)}&limit=20`;
}

async function openChanges(params) {
  const range = CHG.RANGES.some((r) => r.id === params.get("range")) ? params.get("range") : "last";
  chg.range = range;
  const seq = ++chg.seq;
  const ranges = $("chg-ranges");
  ranges.innerHTML = CHG.RANGES.map((r) =>
    `<button type="button" data-range="${r.id}" aria-pressed="${r.id === range}">${esc(r.label)}</button>`).join("");
  for (const b of ranges.querySelectorAll("button")) b.onclick = () => chgSetRange(b.dataset.range, true);
  if (chg.focusRange) { chg.focusRange = false; const p = ranges.querySelector('[aria-pressed="true"]'); if (p) p.focus(); }
  $("chg-intro").textContent = "";
  $("chg-body").setAttribute("aria-busy", "true");
  let sum;
  try { sum = await getJSON(chgSummaryURL(range)); } catch (e) {
    if (seq !== chg.seq) return;
    $("chg-body").removeAttribute("aria-busy");
    $("chg-body").innerHTML = `<div class="chg-empty"><p>Couldn't load the changes: ${esc(e.message)}. Try again in a moment.</p>` +
      `<button type="button" class="button" id="chg-retry">Try again</button></div>`;
    $("chg-retry").onclick = () => openChanges(params);
    return;
  }
  if (seq !== chg.seq) return; // a newer range was asked for meanwhile
  chg.sum = sum;
  $("chg-intro").textContent = CHG.intro(sum, range, fmtLooked);
  const body = $("chg-body");
  body.innerHTML = CHG.viewHTML(sum, range, Date.now());
  body.removeAttribute("aria-busy");
  wireChanges(body);
  const want = params.get("group");
  const h = want && document.getElementById("chg-" + want);
  if (h) { h.scrollIntoView({ block: "start" }); h.focus({ preventScroll: true }); }
  if (CHG.shouldMarkSeen(sum)) {
    try { await post("/api/events/summary/seen", { cursor: sum.cursor }); } catch { /* an API token has no last look */ }
    refreshSince();
  }
}

function chgSetRange(range, focus) {
  chg.focusRange = !!focus;
  location.hash = "#changes" + (range && range !== "last" ? "?range=" + encodeURIComponent(range) : "");
}

function wireChanges(root) {
  for (const b of root.querySelectorAll(".chg-dev")) if (!b.onclick) b.onclick = () => openHost(b.dataset.id);
  for (const b of root.querySelectorAll(".chg-more")) if (!b.onclick) b.onclick = () => chgMore(b);
  for (const b of root.querySelectorAll("[data-range]")) if (!b.onclick) b.onclick = () => chgSetRange(b.dataset.range, false);
}

// chgMore loads the next page of a group, or of a batch, into its list. The
// window is the one the summary reported, so marking the view seen in
// between does not empty it.
async function chgMore(btn) {
  const w = (chg.sum && chg.sum.window) || {};
  const p = new URLSearchParams({ group: btn.dataset.group, offset: btn.dataset.offset, limit: "50" });
  // The summary's cursor fixes the pages: what arrives meanwhile is not on them.
  if (chg.sum && chg.sum.cursor) p.set("upto", String(chg.sum.cursor));
  if (btn.dataset.cause) { p.set("cause", btn.dataset.cause); p.set("batch", btn.dataset.batch); }
  if (w.basis === "last_looked") p.set("after", String(w.after_id || 0));
  else p.set("since", w.since);
  btn.disabled = true;
  let page;
  try { page = await getJSON("/api/events/summary?" + p.toString()); } catch (e) {
    btn.disabled = false;
    toast("Couldn't load more changes: " + e.message);
    return;
  }
  const list = btn.previousElementSibling;
  const before = list.children.length;
  list.insertAdjacentHTML("beforeend", (page.items || []).map((it) => CHG.itemHTML(it, Date.now())).join(""));
  wireChanges(list);
  const offset = Number(btn.dataset.offset) + (page.items || []).length;
  const first = list.children[before];
  if (page.more) { btn.dataset.offset = String(offset); btn.disabled = false; btn.textContent = "Show more"; }
  else btn.remove();
  const target = first && (first.querySelector("button") || first);
  if (target) { if (target === first) first.tabIndex = -1; target.focus(); }
  $("page-live").textContent = `${(page.items || []).length} more shown.`;
}

// ── keeping out: exclusions and accepted findings (design §5, §7, U5) ───────
// The wording and HTML live in keepout.js; this wires them to the API. Every
// signed-in user can read both lists. Only an operator or admin sees the
// write controls, and the server refuses a viewer's writes regardless.
const ko = { rows: [], f: { q: "", reach: "", kind: "", origin: "" }, seq: 0 };

async function refreshKeepOutCounts() {
  const [rows, acc] = await Promise.all([
    getJSON("/api/exclusions").catch(() => null),
    getJSON("/api/security/accepted").catch(() => null),
  ]);
  if (rows) $("rc-exclusions").textContent = KO.countText(rows);
  if (acc) $("rc-accepted").textContent = acc.length ? acc.length.toLocaleString() : "";
}

// koSay announces the result of an action and keeps it on screen in the
// count line, which is not redrawn with the list.
function koSay(msg) {
  $("ko-count").textContent = msg;
  $("page-live").textContent = "";
  setTimeout(() => { $("page-live").textContent = msg; }, 50);
}

async function openExclusions(params) {
  const canEdit = !!(me && me.can_edit);
  if (params.has("q")) ko.f = { q: params.get("q") || "", reach: "", kind: "", origin: "" };
  $("ko-add-btn").classList.toggle("hidden", !canEdit);
  $("ko-form-slot").innerHTML = canEdit ? KO.createFormHTML() : "";
  $("ko-filters").innerHTML = KO.filtersHTML(ko.f);
  $("ko-count").textContent = "";
  wireKeepOutChrome();
  await loadExclusions();
  const id = params.get("id");
  const row = id && document.getElementById("ko-" + id);
  if (row) { row.scrollIntoView({ block: "start" }); row.focus({ preventScroll: true }); }
  else if (id) koSay(`Exclusion ${id} is not in the list. It may have been removed.`);
}

async function loadExclusions() {
  const seq = ++ko.seq;
  $("ko-body").setAttribute("aria-busy", "true");
  let rows;
  try { rows = await getJSON("/api/exclusions"); } catch (e) {
    if (seq !== ko.seq) return;
    $("ko-body").removeAttribute("aria-busy");
    $("ko-body").innerHTML = `<div class="ko-empty"><p>Couldn't load the exclusions: ${esc(e.message)}. Try again in a moment.</p><button type="button" class="button" data-ko="retry">Try again</button></div>`;
    return;
  }
  if (seq !== ko.seq) return;
  ko.rows = rows || [];
  $("ko-intro").textContent = KO.introText(ko.rows);
  $("rc-exclusions").textContent = KO.countText(ko.rows);
  renderExclusionList();
  $("ko-body").removeAttribute("aria-busy");
}

function renderExclusionList() {
  const canEdit = !!(me && me.can_edit);
  $("ko-body").innerHTML = KO.listHTML(ko.rows, ko.f, canEdit, Date.now());
  const shown = KO.filter(ko.rows, ko.f).length;
  if (ko.rows.length && shown !== ko.rows.length) $("ko-count").textContent = `Showing ${shown.toLocaleString()} of ${ko.rows.length.toLocaleString()} exclusions.`;
}

function showAddForm(show) {
  const f = $("ko-add");
  if (!f) return;
  f.classList.toggle("hidden", !show);
  $("ko-add-btn").setAttribute("aria-expanded", String(show));
  if (show) $("ko-target").focus();
  else $("ko-add-btn").focus();
}

// wireKeepOutChrome wires the parts of the screen that are not redrawn with
// the list: the add button and form, the filters, and one click handler for
// every button in the list.
function wireKeepOutChrome() {
  $("ko-add-btn").onclick = () => showAddForm($("ko-add").classList.contains("hidden"));
  const add = $("ko-add");
  if (add) {
    add.querySelector("[data-cancel]").onclick = () => { add.reset(); $("ko-add-error").textContent = ""; showAddForm(false); };
    add.onsubmit = (ev) => { ev.preventDefault(); mutate(() => createExclusion(add)); };
  }
  let timer = null;
  $("ko-q").oninput = (e) => { clearTimeout(timer); timer = setTimeout(() => { ko.f.q = e.target.value; $("ko-count").textContent = ""; renderExclusionList(); }, 120); };
  for (const [id, key] of [["ko-f-reach", "reach"], ["ko-f-kind", "kind"], ["ko-f-origin", "origin"]]) {
    $(id).onchange = (e) => { ko.f[key] = e.target.value; $("ko-count").textContent = ""; renderExclusionList(); };
  }
  $("ko-body").onclick = (ev) => {
    const dev = ev.target.closest(".ko-dev");
    if (dev) { openHost(dev.dataset.open); return; }
    const b = ev.target.closest("[data-ko]");
    if (!b) return;
    const x = ko.rows.find((r) => String(r.id) === b.dataset.id);
    switch (b.dataset.ko) {
      case "retry": loadExclusions(); break;
      case "add": showAddForm(true); break;
      case "clear":
        ko.f = { q: "", reach: "", kind: "", origin: "" };
        $("ko-filters").innerHTML = KO.filtersHTML(ko.f);
        wireKeepOutChrome(); renderExclusionList(); $("ko-q").focus();
        break;
      case "edit": toggleEdit(b, x); break;
      case "approve":
        mutate(() => exclusionWrite(x, () => post(`/api/exclusions/${x.id}/approve`), `Approved. ${x.target} is now ${KO.reachLabel(x.reach, true)}.`));
        break;
      case "dismiss":
        if (!confirm(`Dismiss the suggestion for ${x.target}? Tessera will not suggest that address again.`)) return;
        mutate(() => exclusionWrite(x, () => api("DELETE", `/api/exclusions/${x.id}`), `Dismissed. Tessera will not suggest ${x.target} again.`, true));
        break;
      case "end":
        if (!confirm(`End the exclusion on ${x.target} now? It stays listed as ended, and you can renew it.`)) return;
        mutate(() => exclusionWrite(x, () => api("PATCH", `/api/exclusions/${x.id}`, { expire_now: true }), `Ended. ${x.target} is no longer ${KO.reachLabel(x.reach, true)}.`));
        break;
      case "remove": {
        const what = x.origin === "suggested" ? " Tessera will not suggest that address again." : "";
        if (!confirm(`Remove the exclusion on ${x.target}? Tessera starts probing, alerting on or listing what it covered again.${what}`)) return;
        mutate(() => exclusionWrite(x, () => api("DELETE", `/api/exclusions/${x.id}`), `Removed the exclusion on ${x.target}.`, true));
        break;
      }
    }
  };
  $("ko-body").onsubmit = (ev) => {
    const form = ev.target.closest("form.ko-form");
    if (!form) return;
    ev.preventDefault();
    const x = ko.rows.find((r) => String(r.id) === form.dataset.id);
    const body = { reason: form.querySelector('[name="reason"]').value.trim() };
    const ends = form.querySelector('[name="ends"]');
    if (ends && ends.value === "never") body.never_expires = true;
    else if (ends && ends.value) body.expires_in_days = Number(ends.value);
    mutate(async () => {
      const err = form.querySelector(".ko-error");
      try { await api("PATCH", `/api/exclusions/${x.id}`, body); }
      catch (e) {
        // Renewing a very wide range needs the same second yes as adding one.
        if (!/confirm_broad/.test(e.message)) { err.textContent = `Not saved: ${e.message}.`; return; }
        if (!confirm(`${x.target} is a very wide range. Keep all of it out again?`)) { err.textContent = "Not renewed. Confirm the wide range, or add a narrower one."; return; }
        try { await api("PATCH", `/api/exclusions/${x.id}`, { ...body, confirm_broad: true }); }
        catch (e2) { err.textContent = `Not saved: ${e2.message}.`; return; }
      }
      koSay(`Saved the exclusion on ${x.target}.`);
      await afterExclusionChange(x.id);
    });
  };
}

function toggleEdit(b, x) {
  const form = $("ko-edit-" + x.id);
  const open = form.classList.contains("hidden");
  form.classList.toggle("hidden", !open);
  b.setAttribute("aria-expanded", String(open));
  if (open) {
    form.querySelector("[data-cancel]").onclick = () => { form.classList.add("hidden"); b.setAttribute("aria-expanded", "false"); b.focus(); };
    form.querySelector('[name="reason"]').focus();
  }
}

// exclusionWrite sends one change, reports it and reloads. When the row is
// gone afterwards, focus goes to the heading.
async function exclusionWrite(x, send, said, gone) {
  try { await send(); } catch (e) { koSay(`Not done: ${e.message}.`); return; }
  koSay(said);
  await afterExclusionChange(gone ? null : x.id);
}

async function afterExclusionChange(id) {
  await loadExclusions();
  refresh().catch(() => {});
  const row = id && document.getElementById("ko-" + id);
  if (row) row.focus(); else $("ko-title").focus();
}

async function createExclusion(form) {
  const err = $("ko-add-error");
  err.textContent = "";
  const body = {
    target: form.querySelector('[name="target"]').value.trim(),
    reach: form.querySelector('[name="reach"]:checked').value,
    reason: form.querySelector('[name="reason"]').value.trim(),
  };
  if (!body.target) { err.textContent = "Enter an address, a range, a hardware address or a host name."; $("ko-target").focus(); return; }
  const days = Number(form.querySelector('[name="ends"]').value);
  if (days > 0) body.expires_in_days = days;
  let made;
  try { made = await post("/api/exclusions", body); }
  catch (e) {
    // A very wide range needs a second, deliberate yes.
    if (!/confirm_broad/.test(e.message)) { err.textContent = `Not added: ${e.message}.`; $("ko-target").focus(); return; }
    if (!confirm(`${body.target} is a very wide range. Keep all of it out?`)) { err.textContent = "Not added. Choose a narrower range, or confirm the wide one."; return; }
    try { made = await post("/api/exclusions", { ...body, confirm_broad: true }); }
    catch (e2) { err.textContent = `Not added: ${e2.message}.`; return; }
  }
  form.reset();
  form.classList.add("hidden");
  $("ko-add-btn").setAttribute("aria-expanded", "false");
  koSay(`Added. ${made.target} is ${KO.reachLabel(made.reach, true)}.`);
  await afterExclusionChange(made.id);
}

// ── accepted findings ──
async function openAccepted() {
  const canEdit = !!(me && me.can_edit);
  const body = $("acc-body");
  body.setAttribute("aria-busy", "true");
  let rows;
  try { rows = await getJSON("/api/security/accepted"); } catch (e) {
    body.removeAttribute("aria-busy");
    body.innerHTML = `<div class="ko-empty"><p>Couldn't load the accepted findings: ${esc(e.message)}. Try again in a moment.</p></div>`;
    return;
  }
  body.innerHTML = KO.acceptedHTML(rows, canEdit, Date.now());
  body.removeAttribute("aria-busy");
  $("rc-accepted").textContent = rows.length ? rows.length.toLocaleString() : "";
  body.onclick = (ev) => {
    const dev = ev.target.closest(".ko-dev");
    if (dev) { openHost(dev.dataset.open); return; }
    const b = ev.target.closest('[data-acc="withdraw"]');
    if (!b) return;
    const title = b.closest("li").querySelector("h3").textContent.trim();
    if (!confirm(`Withdraw the acceptance of ${title}? The finding counts against the device and alerts again.`)) return;
    mutate(async () => {
      try { await post("/api/security/unsuppress", { stable_id: b.dataset.id, proto: b.dataset.proto, port: Number(b.dataset.port) }); }
      catch (e) { toast(`Not withdrawn: ${e.message}`); return; }
      toast(`Withdrew the acceptance of ${title}.`);
      await openAccepted();
      $("acc-title").focus();
    });
  };
}

// ── how Tessera sees: sources, coverage and corrections (U6) ────────────────
const SEES = window.TesseraSees;

// seesLoad fills one of the three screens: it marks the body busy, fetches,
// and on failure says what happened and offers to try again.
async function seesLoad(bodyId, what, fetcher, render) {
  const body = $(bodyId);
  body.setAttribute("aria-busy", "true");
  let data;
  try { data = await fetcher(); } catch (e) {
    body.removeAttribute("aria-busy");
    body.innerHTML = `<div class="ko-empty"><p>Couldn't load ${esc(what)}: ${esc(e.message)}. Try again in a moment.</p>` +
      `<button type="button" class="button" data-sees-retry>Try again</button></div>`;
    body.querySelector("[data-sees-retry]").onclick = () => seesLoad(bodyId, what, fetcher, render);
    return;
  }
  body.innerHTML = render(data);
  body.removeAttribute("aria-busy");
}

function openSources() {
  return seesLoad("src-body", "the sources",
    () => Promise.all([getJSON("/api/v1/coverage"), getJSON("/api/v1/status").catch(() => [])]),
    ([cov, st]) => SEES.sourcesHTML(cov, st, { isAdmin: !!(me && me.is_admin) }));
}

function openCoverage() {
  return seesLoad("cov-body", "coverage", () => getJSON("/api/v1/coverage"), (cov) => SEES.coverageHTML(cov));
}

function openCorrections() {
  const body = $("cor-body");
  body.onclick = (ev) => {
    const dev = ev.target.closest(".ko-dev");
    if (dev) openHost(dev.dataset.open);
  };
  return seesLoad("cor-body", "the corrections", () => getJSON("/api/v1/corrections"), (c) => SEES.correctionsHTML(c, { canEdit: !!(me && me.can_edit) }));
}

// ── full-page views (router) ─────────────────────────────────────────────────
const VIEWS = ["network", "changes", "exclusions", "accepted", "sources", "coverage", "corrections", "devices", "activity", "topology", "ports", "observations", "security", "system", "settings", "design"];
// 1.x bookmarks: the dashboard's content is now All devices.
const VIEW_ALIASES = { dashboard: "devices" };
let currentView = "";

// route splits the hash into a view name and its parameters:
// #network?net=192.0.2.0/24&view=list&ip=192.0.2.12
function route() {
  const h = (location.hash || "").replace(/^#/, "");
  const q = h.indexOf("?");
  const name = q < 0 ? h : h.slice(0, q);
  return { name: VIEW_ALIASES[name] || name || "network", params: new URLSearchParams(q < 0 ? "" : h.slice(q + 1)) };
}

function showView(name, params) {
  if (!VIEWS.includes(name)) name = "network";
  params = params || new URLSearchParams();
  closePanels();
  hideTip();
  currentView = name;
  for (const v of VIEWS) $("view-" + v).classList.toggle("hidden", v !== name);
  for (const a of document.querySelectorAll("#rail a[data-view]")) {
    const here = a.dataset.view === name && (a.dataset.section || "") === (params.get("section") || "");
    if (here) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  }
  if (route().name !== name) {
    const qs = params.toString();
    history.replaceState(null, "", "#" + name + (qs ? "?" + qs : ""));
  }
  window.scrollTo(0, 0);
  if (name === "network") openNetwork(params);
  else if (name === "changes") openChanges(params);
  else if (name === "exclusions") openExclusions(params);
  else if (name === "accepted") openAccepted();
  else if (name === "sources") openSources();
  else if (name === "coverage") openCoverage();
  else if (name === "corrections") openCorrections();
  else if (name === "topology") renderTopology();
  else if (name === "settings") openSettings().then(() => {
    const sec = params.get("section") && document.getElementById("settings-" + params.get("section"));
    if (sec) sec.scrollIntoView({ block: "start" });
  });
  else if (name === "observations") renderObservations(true);
  else if (name === "security") renderSecurity();
  else if (name === "ports") renderPortmap();
  else if (name === "activity") renderActivity();
  else if (name === "system") renderSystem();
  else if (name === "design") window.TesseraDesign.render($("view-design"), savePrefs);
  if (name !== "network") for (const b of document.querySelectorAll("#rail-nets .net")) b.setAttribute("aria-current", "false");
}

// ── global search palette (Cmd/Ctrl-K, or "/") ───────────────────────────────
let paletteSubnets = null, paletteServices = null, paletteMatches = [], paletteSel = 0, paletteOpener = null;

async function openPalette() {
  if (typeof me === "undefined" || !me) return;
  paletteOpener = FOCUS.remember(document.activeElement, document.body);
  // Show immediately — hosts are searchable at once from the live hostsData cache.
  $("palette").classList.remove("hidden");
  const inp = $("palette-input");
  inp.value = ""; paletteMatches = []; paletteSel = 0;
  renderPaletteResults("");
  inp.focus();
  // Fill in subnets + services in the background, then re-render with the query.
  if (paletteSubnets === null) {
    paletteSubnets = await getJSON("/api/subnets").catch(() => []);
    paletteServices = await getJSON("/api/services").catch(() => []);
    if (!$("palette").classList.contains("hidden")) renderPaletteResults(inp.value);
  }
}
// Closing the palette hands focus back to what had it, or, if that is gone,
// to the device dialog still open underneath; hiding the focused input alone
// would drop the keyboard onto the page body.
function closePalette() {
  $("palette").classList.add("hidden");
  const o = paletteOpener; paletteOpener = null;
  FOCUS.restore(o, (id) => document.getElementById(id), panelOpen() ? $("detail-close") : null);
}

function paletteSearch(q) {
  q = q.trim().toLowerCase();
  const terms = q ? q.split(/\s+/) : [];
  const hit = (hay) => terms.every((t) => hay.includes(t));
  const out = [];
  // Hosts (from the already-loaded inventory).
  for (const h of hostsData) {
    const hay = [h.display_name, h.vendor, h.model, h.device_class, osLabel(h),
      (h.ips || []).join(" "), (h.macs || []).join(" "), (h.tags || []).join(" ")].join(" ").toLowerCase();
    if (hit(hay)) out.push({ kind: "device", icon: "🖥", title: h.display_name || (h.ips || [])[0] || (h.macs || [])[0] || h.stable_id,
      sub: [(h.ips || [])[0], h.model || h.device_class].filter(Boolean).join(" · "), act: () => openHost(h.stable_id) });
  }
  for (const s of (paletteSubnets || [])) {
    const hay = [s.cidr, s.name, s.gateway].join(" ").toLowerCase();
    if (hit(hay)) out.push({ kind: "subnet", icon: "🧮", title: s.cidr, sub: s.name || s.source || "", act: () => {
      if (s.cidr.includes(":")) { openSubnet(s.id); return; }
      selectNetwork(s.cidr);
    } });
  }
  for (const sv of (paletteServices || [])) {
    const hay = [sv.service, sv.proto, String(sv.port), sv.host].join(" ").toLowerCase();
    if (hit(hay) && sv.stable_id) out.push({ kind: "service", icon: "🔌", title: `${sv.proto}/${sv.port}${sv.service ? " " + sv.service : ""}`,
      sub: [sv.host, sv.banner].filter(Boolean).join(" · "), act: () => openHost(sv.stable_id) });
  }
  return out.slice(0, 40);
}

function renderPaletteResults(q) {
  paletteMatches = paletteSearch(q);
  if (paletteSel >= paletteMatches.length) paletteSel = Math.max(0, paletteMatches.length - 1);
  const box = $("palette-results");
  if (!paletteMatches.length) {
    box.innerHTML = q.trim() ? `<div class="pal-empty">No matches.</div>` : `<div class="pal-empty">Search across devices, subnets, and services. ↑↓ to move, Enter to open.</div>`;
    return;
  }
  box.innerHTML = paletteMatches.map((m, i) => `<div class="pal-row ${i === paletteSel ? "sel" : ""}" data-i="${i}">
    <span class="pal-ico">${m.icon}</span><span class="pal-title">${esc(m.title)}</span>
    <span class="pal-kind">${m.kind}</span>${m.sub ? `<span class="pal-sub">${esc(m.sub)}</span>` : ""}</div>`).join("");
  for (const r of box.querySelectorAll(".pal-row")) r.onclick = () => choosePalette(Number(r.dataset.i));
}
function choosePalette(i) {
  const m = paletteMatches[i];
  if (!m) return;
  closePalette();
  m.act();
}
function movePaletteSel(d) {
  if (!paletteMatches.length) return;
  paletteSel = (paletteSel + d + paletteMatches.length) % paletteMatches.length;
  const box = $("palette-results");
  box.querySelectorAll(".pal-row").forEach((r, i) => r.classList.toggle("sel", i === paletteSel));
  const sel = box.querySelector(".pal-row.sel");
  if (sel) sel.scrollIntoView({ block: "nearest" });
}

document.addEventListener("keydown", (e) => {
  const paletteOpen = !$("palette").classList.contains("hidden");
  const typing = /^(input|textarea|select)$/i.test((e.target.tagName || "")) || e.target.isContentEditable;
  if ((e.key === "k" || e.key === "K") && (e.metaKey || e.ctrlKey)) { e.preventDefault(); paletteOpen ? closePalette() : openPalette(); return; }
  if (e.key === "/" && !typing && !paletteOpen) { e.preventDefault(); openPalette(); return; }
  if (!paletteOpen) return;
  if (e.key === "Escape") { e.preventDefault(); closePalette(); }
  else if (e.key === "ArrowDown") { e.preventDefault(); movePaletteSel(1); }
  else if (e.key === "ArrowUp") { e.preventDefault(); movePaletteSel(-1); }
  else if (e.key === "Enter") { e.preventDefault(); choosePalette(paletteSel); }
});

async function init() {
  try { me = await fetch("/api/me").then((r) => (r.ok ? r.json() : Promise.reject())); }
  catch { showLogin(); return; }
  hideLogin(); syncPrefs(); renderUserbar(); setupSortHeaders(); setupObservations(); renderFooter();
  $("palette-input").oninput = (e) => { paletteSel = 0; renderPaletteResults(e.target.value); };
  $("palette").onclick = (e) => { if (e.target.id === "palette") closePalette(); };
  await refresh().catch((e) => toast("Couldn't load inventory: " + e.message));
  // Restore the view from the URL hash (deep-link, back button); the network
  // floor is the default.
  const r = route();
  showView(r.name, r.params);
  window.onhashchange = () => { const r = route(); showView(r.name, r.params); };
}
async function renderFooter() {
  try {
    const v = await getJSON("/api/version");
    $("footer").textContent = `Tessera v${v.version}` + (v.build && v.build !== "dev" ? ` · build ${v.build}` : "") + " · ";
  } catch { /* footer is best-effort */ }
  const sheet = document.createElement("a");
  sheet.href = "#design"; sheet.textContent = "Component sheet";
  $("footer").appendChild(sheet);
}
init();
setInterval(() => { if (me && $("login").classList.contains("hidden")) refresh().catch(() => {}); }, 15000);
