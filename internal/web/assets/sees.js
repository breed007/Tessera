// How Tessera sees: the sources, coverage and corrections screens
// (docs/design-2.0.md §5 and §7, milestone U6).
//
// This file holds what can be decided without a page: each source's state
// in words, what to do about it, what the coverage report means, and the
// HTML for the three screens. app.js fetches /api/v1/coverage,
// /api/v1/status and /api/v1/corrections and wires the links.
// jstest/sees.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const num = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;
  const HOUR = 3600000;
  const zeroTime = (t) => !t || String(t).startsWith("0001");

  // The changes view and the ledger own some of the words; this file uses
  // theirs when they are loaded, so a collector or a source reads the same
  // on every screen.
  const changes = () => root.TesseraChanges;
  const ledger = () => root.TesseraLedger;
  const sourcePhrase = (s) => (ledger() ? ledger().sourcePhrase(s) : s);
  const sourceLabel = (s) => (ledger() ? ledger().sourceLabel(s) : s);

  function ago(iso, now) {
    if (changes()) return changes().ago(iso, now);
    return String(iso || "");
  }
  // defaultWhen is a moment as the reader's locale writes it.
  const defaultWhen = (iso) => new Date(iso).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  const timeHTML = (iso, when) => `<time datetime="${esc(iso)}">${esc(when(iso))}</time>`;

  // humanize rewrites the server's RFC 3339 moments in a sentence the way
  // the reader's locale writes them.
  const humanize = (s, when) => String(s || "").replace(/\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\b/g, (m) => when(m));

  // ── sources ──

  // What each collector is, what it reads, and what to do when it is
  // unhealthy. settings names the section of Settings that configures it.
  const SOURCES = {
    unifi: {
      name: "UniFi controller",
      reads: "Clients, network devices and networks the controller knows about.",
      fix: "Check that the controller is up and that the account Tessera signs in with still works. Settings has a test button for it.",
      settings: true,
    },
    proxmox: {
      name: "Proxmox VE",
      reads: "Virtual machines and containers, with their addresses and hardware addresses.",
      fix: "Check that every node answers and that Tessera's API token is still valid. A node that is down for maintenance is read in part; the rest are still read.",
      settings: true,
    },
    "dhcp-leases": {
      name: "DHCP lease file",
      reads: "Addresses your DHCP server handed out, with hardware addresses and names.",
      fix: "Check that the lease file is still at the configured path and that Tessera can read it.",
      settings: true,
    },
    dns: {
      name: "DNS",
      reads: "Names for addresses, from your DNS server or a hosts file.",
      fix: "Check that the DNS source answers and that Tessera may read it. Settings has a test button for it.",
      settings: true,
    },
    active: {
      name: "Active sweep",
      reads: "Devices that answer ping, TCP, SNMP, mDNS and identity probes in the configured scopes.",
      fix: "Check the scopes and the egress interface in Settings, and what this install cannot see on the coverage screen.",
      settings: true,
    },
    passive: {
      name: "Packet capture",
      reads: "ARP, DHCP fingerprints, and the mDNS, SSDP and NetBIOS names devices announce on their own.",
      fix: "Capture needs a build with packet capture, capture turned on in the configuration file, and an interface that sees the traffic, such as a mirror port. The log names the interface and the error.",
      settings: false,
    },
    fingerbank: {
      name: "Fingerbank",
      reads: "Device identification from DHCP fingerprints.",
      fix: "Check the API key and that the server can reach Fingerbank. Settings has a test button for it.",
      settings: true,
    },
  };

  function sourceInfo(name) {
    if (SOURCES[name]) return SOURCES[name];
    const m = /^proxmox:(.+)$/.exec(name || "");
    if (m) return { ...SOURCES.proxmox, name: `Proxmox VE (instance ${m[1]})` };
    return { name: name, reads: "", fix: "Check this collector's settings and the log.", settings: true };
  }

  // The state of a source in words. trouble marks the states an operator
  // should act on.
  const STATES = {
    flapping: { text: "Keeps failing and recovering", trouble: true },
    unreachable: { text: "Cannot be read", trouble: true },
    collapsed: { text: "Reporting far fewer devices than usual", trouble: true },
    partial: { text: "Read in part", trouble: true },
    failed: { text: "The last attempt failed", trouble: true },
    off: { text: "Not capturing", trouble: true },
    honeypots: { text: "Honeypot list unreadable", trouble: true },
    learning: { text: "Learning its usual size", trouble: false },
    ok: { text: "Working", trouble: false },
    listening: { text: "Listening", trouble: false },
    waiting: { text: "No reading yet", trouble: false },
  };

  // subject names a source at the start of a sentence, as the changes view
  // does.
  function subject(name) {
    const m = /^proxmox:(.+)$/.exec(name || "");
    if (changes()) return m ? `${changes().collectorName("proxmox")} (instance ${m[1]})` : changes().collectorName(name);
    return `The ${sourceInfo(name).name}`;
  }

  // HONEYPOT_FIX is what to check when a controller's honeypot list cannot
  // be read.
  const HONEYPOT_FIX = "Check that the account Tessera signs in with can still read the controller's settings, and whether a controller update moved or changed the honeypot list. Until the list reads again, add any new honeypot under Exclusions yourself.";

  // honeypotBlind is the cannot-see entry saying this source's honeypot list
  // cannot be read, if there is one.
  const honeypotBlind = (name, cannotSee) => (cannotSee || []).find((b) => b.id === "honeypot_list_unread" && b.subject === name);

  // sourceState decides one source's state from its health (h), history
  // (hist), its last-cycle status (st) and the cannot-see list (packet
  // capture, and a controller's honeypot list). A source that cannot be read
  // at all says that first; one that reads its devices but not its honeypot
  // list says the second.
  function sourceState(name, h, hist, st, cannotSee) {
    const base = baseState(name, h, hist, st, cannotSee);
    if (honeypotBlind(name, cannotSee) && (base === "ok" || base === "learning" || base === "waiting")) return "honeypots";
    return base;
  }

  function baseState(name, h, hist, st, cannotSee) {
    if (hist && hist.flapping) return "flapping";
    if (h) {
      if (h.state === "unreachable") return "unreachable";
      if (h.state === "collapsed") return "collapsed";
      if (h.unread > 0) return "partial";
      if (h.state === "learning") return zeroTime(h.last_at) ? "waiting" : "learning";
      return "ok";
    }
    if (name === "passive") {
      return (cannotSee || []).some((b) => b.id === "packet_capture_off") ? "off" : "listening";
    }
    if (st && st.state === "error") return "failed";
    if (st && st.state === "ok") return "ok";
    return "waiting";
  }

  // trendText sums up a source's cycles over the window in one sentence.
  function trendText(hist, now, when) {
    if (!hist || hist.reads + hist.failed < 2) return "";
    const span = zeroTime(hist.from) ? 0 : now - Date.parse(hist.from);
    const lead = span >= 47 * HOUR ? "Over the last two days" : `Since ${when(hist.from)}`;
    let s = lead;
    if (hist.reads) {
      s += hist.min === hist.max ? ` it reported ${plural(hist.min, "device", "devices")} every time` : ` it reported between ${num(hist.min)} and ${num(hist.max)} devices`;
      s += ` across ${plural(hist.reads, "read", "reads")}`;
      s += hist.failed ? `, and ${plural(hist.failed, "read", "reads")} failed.` : ".";
    } else {
      s += `, all ${plural(hist.failed, "read", "reads")} failed.`;
    }
    return s;
  }

  // sourceModel is everything the sources screen says about one source.
  function sourceModel(name, cov, statuses, now, when) {
    when = when || defaultWhen;
    const h = (cov.collectors || []).find((c) => c.name === name);
    const hist = (cov.history || []).find((x) => x.name === name);
    const st = (statuses || []).find((x) => x.name === name);
    const info = sourceInfo(name);
    const state = sourceState(name, h, hist, st, cov.cannot_see);
    const lines = [];
    if (h && h.reason) lines.push(humanize(h.reason, when));
    if (name === "passive") {
      const off = (cov.cannot_see || []).find((b) => b.id === "packet_capture_off");
      if (off) lines.push(off.reason);
    }
    if (st && !h && st.detail && state === "ok") lines.push(st.detail);
    const hp = honeypotBlind(name, cov.cannot_see);
    if (hp) lines.push(humanize(hp.reason, when));
    if (h && !zeroTime(h.last_at) && state !== "unreachable") lines.push(`Last read ${ago(h.last_at, now)}.`);
    else if (!h && st && !zeroTime(st.last_run)) lines.push(`Last ran ${ago(st.last_run, now)}.`);
    // The last good read matters while the source is failing now; a
    // flapping source that just read fine has said when above.
    if (state === "unreachable" || state === "failed" || (state === "flapping" && h && h.state === "unreachable")) {
      if (hist && hist.last_good_at) lines.push(`Last read successfully ${ago(hist.last_good_at, now)}, with ${plural(hist.last_good_count, "device", "devices")}.`);
      else if (h || hist) lines.push("No successful read in the last two days.");
    }
    const trend = trendText(hist, now, when);
    if (trend) lines.push(trend);
    if (state === "flapping") {
      lines.push(`It has kept failing and recovering since ${when(hist.flapping_since)}. The changes view lists this once, not every failure and recovery, until it is steady.`);
    }
    const err = (h && h.error) || (st && st.state === "error" && st.err) || (hp && hp.detail) || "";
    return {
      name, label: info.name, reads: info.reads, state, stateText: STATES[state].text,
      trouble: STATES[state].trouble, holding: !!(h && h.holding_offline), lines, error: err,
      // How many honeypot exclusions are kept; null when no count is stated
      // (a viewer), so the top sentence never claims a number it lacks.
      honeypotsKept: hp && Number.isInteger(hp.kept) ? hp.kept : null,
      fix: state === "honeypots" ? HONEYPOT_FIX : STATES[state].trouble ? info.fix : "", settings: info.settings,
    };
  }

  // sourceNames is every source worth a row: those running, and any with
  // health or history (a collector turned off still has its last cycles).
  function sourceNames(cov, statuses) {
    const names = new Set(cov.running || []);
    for (const c of cov.collectors || []) names.add(c.name);
    for (const s of statuses || []) names.add(s.name);
    const order = Object.keys(SOURCES);
    const rank = (n) => { const i = order.indexOf(n.replace(/:.*$/, "")); return i < 0 ? order.length : i; };
    return [...names].sort((a, b) => rank(a) - rank(b) || a.localeCompare(b));
  }

  // honeypotKeptText says what an unreadable honeypot list leaves in place,
  // matching the coverage entry: kept exclusions, none to keep, or, with no
  // count (a viewer), whatever was last read.
  function honeypotKeptText(kept) {
    if (kept === null || kept === undefined) return "Any honeypot exclusions Tessera last read from it stay in place; a honeypot added on the controller since then is not excluded.";
    if (kept > 0) return "Tessera is keeping the honeypot exclusions it last read; a honeypot added on the controller since then is not excluded.";
    return "Tessera has no honeypot exclusions from it to keep, so no honeypot on the controller is excluded from probing.";
  }

  // warnings are the sentences at the top of the sources screen: each
  // source that is holding devices back from being reported offline, and
  // why, in plain words.
  function warnings(models) {
    const out = [];
    for (const m of models) {
      const who = subject(m.name);
      switch (m.state) {
        case "collapsed":
          out.push(`${who} is reporting far fewer devices than usual. Tessera is not marking the devices it stopped reporting offline, because a source that suddenly returns a fraction of its devices is more likely broken than the devices gone.`);
          break;
        case "unreachable":
          out.push(`${who} cannot be read. Devices only it reports are not marked offline until it can be read again.`);
          break;
        case "partial":
          out.push(`${who} was read only in part. Devices the unread part reported are not marked offline while this lasts.`);
          break;
        case "flapping":
          out.push(`${who} keeps failing and recovering.`);
          break;
        case "honeypots":
          out.push(`${who} is read, but its honeypot list is not. ${honeypotKeptText(m.honeypotsKept)}`);
          break;
        default:
          if (m.holding) out.push(`${who} recovered recently. Devices it has not reported again have a while to reappear before they are marked offline.`);
      }
    }
    return out;
  }

  function sourceHTML(m, isAdmin) {
    const lines = m.lines.map((l) => `<p>${esc(l)}</p>`).join("");
    const err = m.error ? `<details class="sees-detail"><summary>What the source said</summary><p>${esc(m.error)}</p></details>` : "";
    let fix = "";
    if (m.fix) {
      const where = m.settings ? (isAdmin ? ` <a href="#settings">Open settings</a>` : " Settings are open to administrators.") : "";
      fix = `<p class="sees-fix"><b>What to do:</b> ${esc(m.fix)}${where}</p>`;
    }
    return `<li class="sees-item${m.trouble ? " trouble" : ""}" data-source="${esc(m.name)}">` +
      `<h2>${esc(m.label)} <span class="sees-state">${esc(m.stateText)}</span></h2>` +
      (m.reads ? `<p class="sees-reads">${esc(m.reads)}</p>` : "") + lines + err + fix + `</li>`;
  }

  // sourcesHTML is the whole sources screen below its heading.
  function sourcesHTML(cov, statuses, opts) {
    const o = opts || {};
    const now = o.now || Date.now();
    const names = sourceNames(cov, statuses);
    if (!names.length) {
      return `<div class="ko-empty"><p>Tessera is not reading any source yet, so it knows only what it hears on its own interface. ` +
        (o.isAdmin
          ? `Turn on a source in Settings: the UniFi controller or Proxmox VE list their devices at once, and the active sweep finds devices in the scopes you give it.</p><a class="button" href="#settings">Open settings</a></div>`
          : `An administrator turns sources on in Settings.</p></div>`);
    }
    const models = names.map((n) => sourceModel(n, cov, statuses, now, o.when));
    const warn = warnings(models);
    const top = warn.length
      ? `<div class="sees-warn" role="note"><p><b>${esc(warn[0])}</b></p>${warn.slice(1).map((w) => `<p>${esc(w)}</p>`).join("")}` +
        `<p><a href="#changes">See what changed</a></p></div>`
      : `<p class="sees-calm">Every source is being read.</p>`;
    return top + `<ul class="sees-list">${models.map((m) => sourceHTML(m, o.isAdmin)).join("")}</ul>`;
  }

  // ── coverage ──

  // What each kind of rule reads, and what it needs to fire.
  const SIGNALS = {
    port: { what: "Open ports the active sweep found", needs: "active" },
    banner: { what: "Service banners the active sweep read", needs: "active" },
    tcp: { what: "How a device answers a TCP probe", needs: "active" },
    dhcp: { what: "DHCP fingerprints heard by packet capture", needs: "capture" },
    vendor: { what: "The maker behind a hardware address", needs: "mac" },
    hostname: { what: "The names devices use", needs: "" },
    apple: { what: "The model an Apple device announces", needs: "" },
    os: { what: "An operating system a source reported", needs: "" },
  };
  const SIGNAL_ORDER = Object.keys(SIGNALS);

  // blocked says why rules that need something cannot fire on this install,
  // or "" when nothing stops them.
  function blocked(needs, cov) {
    const running = new Set(cov.running || []);
    const blind = new Set((cov.cannot_see || []).map((b) => b.id));
    switch (needs) {
      case "active":
        return running.size && !running.has("active") ? "The active sweep is off here, so these cannot fire. Turning it on in Settings lets them." : "";
      case "capture":
        return blind.has("packet_capture_off") ? "Packet capture is not running here, so these cannot fire until it is." : "";
      case "mac":
        return blind.has("unprivileged_container") ? "In an unprivileged container Tessera learns hardware addresses only on its own segment, so these fire only for devices there and those a controller reports." : "";
      case "identity":
        return running.size && !running.has("active") ? "Identity probes run in the active sweep, which is off here." : "";
    }
    return "";
  }

  // CHANGE says what would change each thing this install cannot see.
  const CHANGE = {
    unprivileged_container: "Run Tessera on the host or in a privileged container, or let a controller such as UniFi or Proxmox VE report the devices on other segments.",
    packet_capture_off: "Use a build with packet capture, turn capture on in the configuration file, and give it an interface that sees the traffic, such as a mirror port.",
    icmp_off: "Turn on ICMP echo for the active sweep in Settings.",
    icmp_unavailable: "Allow unprivileged ICMP sockets (the net.ipv4.ping_group_range setting) or grant Tessera the CAP_NET_RAW capability.",
    scope_skipped: "Change the scope in Settings, or fix what the reason names.",
    controller_unreachable: "The sources screen says what to do.",
    source_unreadable: "The sources screen says what to do.",
    collector_collapsed: "The sources screen says what to do.",
    honeypot_list_unread: "The sources screen says what to do.",
    excluded_scope: "Exclusions are yours to change on the exclusions screen.",
  };
  const CHANGE_LINK = {
    controller_unreachable: ["#sources", "Open sources"],
    source_unreadable: ["#sources", "Open sources"],
    collector_collapsed: ["#sources", "Open sources"],
    honeypot_list_unread: ["#sources", "Open sources"],
    excluded_scope: ["#exclusions", "Open exclusions"],
  };

  function blindHTML(b, when) {
    const link = CHANGE_LINK[b.id];
    const change = CHANGE[b.id] ? `<p class="sees-fix"><b>What would change it:</b> ${esc(CHANGE[b.id])}${link ? ` <a href="${link[0]}">${esc(link[1])}</a>` : ""}</p>` : "";
    const detail = b.detail ? `<details class="sees-detail"><summary>The error</summary><p>${esc(b.detail)}</p></details>` : "";
    return `<li class="sees-item">${b.subject && b.id === "excluded_scope" ? `<h3 class="ko-target">${esc(b.subject)}</h3>` : ""}<p>${esc(humanize(b.reason, when || defaultWhen))}</p>${detail}${change}</li>`;
  }

  function cannotSeeHTML(cov, when) {
    const list = cov.cannot_see || [];
    if (!list.length) {
      return `<p class="sees-calm">Nothing Tessera can check about itself is out of view: capture, ICMP, its scopes, its sources and the exclusions all let it see.</p>`;
    }
    return `<ul class="sees-list">${list.map((b) => blindHTML(b, when)).join("")}</ul>`;
  }

  // ruleRows are the rules that have fired, the most devices first.
  function firedRules(cov) {
    return (cov.rules || []).filter((r) => r.fired)
      .sort((a, b) => b.hosts - a.hosts || b.decided - a.decided || a.id.localeCompare(b.id));
  }

  function firedHTML(cov, now) {
    const rows = firedRules(cov);
    if (!rows.length) {
      return `<p class="sees-calm">No rule has fired yet. Rules fire as sources report devices; if nothing is being read, the sources screen says why.</p>`;
    }
    const tr = rows.map((r) => `<tr><th scope="row" class="ko-target">${esc(r.id)}</th>` +
      `<td>${esc((SIGNALS[r.signal] || { what: r.signal }).what)}</td>` +
      `<td>${r.hosts ? num(r.hosts) : "None now"}</td><td>${num(r.decided)}</td>` +
      `<td>${r.last_fired ? `<time datetime="${esc(r.last_fired)}">${esc(ago(r.last_fired, now))}</time>` : ""}</td></tr>`).join("");
    return `<p class="list-count">${plural(rows.length, "rule has", "rules have")} fired, of ${num((cov.rules || []).length)}.</p>` +
      `<div class="sees-scroll"><table class="sees-table"><caption class="sr-only">Rules that fired</caption><thead><tr><th scope="col">Rule</th><th scope="col">What it reads</th>` +
      `<th scope="col">Devices it matches now</th><th scope="col">Devices it helped decide</th><th scope="col">Last fired</th></tr></thead><tbody>${tr}</tbody></table></div>`;
  }

  // deadGroups are the rules that have never fired, by what they read, each
  // with why they may not fire here.
  function deadGroups(cov) {
    const by = {};
    for (const r of cov.rules || []) {
      if (r.fired) continue;
      (by[r.signal] = by[r.signal] || []).push(r.id);
    }
    const sig = Object.keys(by).sort((a, b) => {
      const ia = SIGNAL_ORDER.indexOf(a), ib = SIGNAL_ORDER.indexOf(b);
      return (ia < 0 ? 99 : ia) - (ib < 0 ? 99 : ib) || a.localeCompare(b);
    });
    return sig.map((s) => {
      const info = SIGNALS[s] || { what: s, needs: "" };
      return { signal: s, what: info.what, rules: by[s], why: blocked(info.needs, cov) };
    });
  }

  function deadHTML(cov, now) {
    const groups = deadGroups(cov);
    const probes = (cov.identity_probes || []).filter((p) => !p.fired);
    const firedProbes = (cov.identity_probes || []).filter((p) => p.fired);
    const quiet = "No device here has matched these yet. Rules for kinds of device you do not have never will, and that is fine.";
    let html = "";
    if (!groups.length) html += `<p class="sees-calm">Every rule has fired on this network at least once.</p>`;
    else {
      html += `<ul class="sees-list">${groups.map((g) => `<li class="sees-item"><h3>${esc(g.what)}</h3>` +
        `<p class="sees-rules">${g.rules.map((r) => `<span class="ko-target">${esc(r)}</span>`).join(", ")}</p>` +
        `<p>${esc(g.why || quiet)}</p></li>`).join("")}</ul>`;
    }
    html += `<h3 class="sees-sub">Identity probes</h3>`;
    const idWhy = blocked("identity", cov);
    const probeLine = (p) => `<li class="sees-item"><h4>${esc(p.label)}</h4><p class="sees-reads">Read by ${esc(p.probe)}.</p>` +
      (p.fired
        ? `<p>${plural(p.identifiers, "identifier", "identifiers")} seen; ${plural(p.hosts_keyed, "device is", "devices are")} known by one. Last seen ${p.last_fired ? `<time datetime="${esc(p.last_fired)}">${esc(ago(p.last_fired, now))}</time>` : "before"}.</p>`
        : `<p>Never seen. ${esc(idWhy || "No device here has answered it yet.")}</p>`) + `</li>`;
    html += `<ul class="sees-list">${probes.concat(firedProbes).map(probeLine).join("")}</ul>`;
    return html;
  }

  // coverageHTML is the whole coverage screen below its heading.
  function coverageHTML(cov, opts) {
    const now = (opts && opts.now) || Date.now();
    return `<section class="ko-section" aria-labelledby="cov-blind-h"><h2 id="cov-blind-h">What this install cannot see</h2>${cannotSeeHTML(cov, opts && opts.when)}</section>` +
      `<section class="ko-section" aria-labelledby="cov-fired-h"><h2 id="cov-fired-h">Rules that fired on this network</h2>${firedHTML(cov, now)}</section>` +
      `<section class="ko-section" aria-labelledby="cov-dead-h"><h2 id="cov-dead-h">Rules and probes that never fired</h2>${deadHTML(cov, now)}</section>`;
  }

  // ── corrections ──

  // The words for each attribute an operator can override.
  const CORRECTION_LABELS = { device_class: "Kind", os_guess: "Operating system", model: "Model", hostname: "Hostname" };
  const attrLabel = (a) => CORRECTION_LABELS[a] || a;

  const joinAnd = (xs) => (xs.length < 2 ? xs.join("") : xs.slice(0, -1).join(", ") + " and " + xs[xs.length - 1]);

  // overrideText is one override as a sentence: what was set by hand and
  // what Tessera would conclude without it. canEdit addresses an operator or
  // admin as the one who set it; a viewer did not, so it reads neutrally.
  function overrideText(o, canEdit) {
    const rules = (o.rules || []).length ? ` (${o.rules.length === 1 ? "rule" : "rules"} ${joinAnd(o.rules)})` : "";
    return `${attrLabel(o.attribute)}: ${canEdit ? "you set" : "an operator set"} “${o.manual}”; Tessera would say “${o.value}”, from ${sourcePhrase(o.source)}${rules}, confidence ${num(o.confidence)}.`;
  }

  const reportURL = (id, part) => `/api/v1/corrections/report?id=${encodeURIComponent(id)}&download=${part}`;
  const REPORT_NOTE = "Each report is built and redacted by this server and downloaded to your computer; nothing is sent anywhere. Read both files before you post them.";

  // reportLinksHTML is a device's "Report this" downloads.
  function reportLinksHTML(id, name) {
    return `<div class="actions"><a class="button" href="${esc(reportURL(id, "fixture"))}" download aria-label="Report this: download the fixture for ${esc(name)}">Report this: fixture</a>` +
      `<a class="button" href="${esc(reportURL(id, "issue"))}" download aria-label="Download the issue text for ${esc(name)}">Issue text</a></div>`;
  }

  function hostName(h) { return h.display_name || h.stable_id; }

  function correctionHostHTML(h, when, canEdit) {
    const name = hostName(h);
    const items = (h.overrides || []).map((o) => `<li>${esc(overrideText(o, canEdit))}` +
      (zeroTime(o.manual_at) ? "" : ` <span class="ko-meta">Set ${timeHTML(o.manual_at, when)}.</span>`) + `</li>`).join("");
    return `<li class="ko sees-host"><h3><button type="button" class="ko-dev" data-open="${esc(h.stable_id)}">${esc(name)}</button></h3>` +
      `<ul class="sees-overrides">${items}</ul>${reportLinksHTML(h.stable_id, name)}</li>`;
  }

  function rankText(r) {
    const who = r.rule ? r.rule : `${sourceLabel(r.source)}, on its own`;
    const what = joinAnd((r.attributes || []).map((a) => attrLabel(a).toLowerCase()));
    return { who, line: `Overridden ${plural(r.overrides, "time", "times")} on ${plural(r.hosts, "device", "devices")}${what ? `, for ${what}` : ""}${r.rule ? `, from ${sourcePhrase(r.source)}` : ""}.` };
  }

  // correctionsHTML is the whole corrections screen below its heading.
  function correctionsHTML(c, opts) {
    const when = (opts && opts.when) || defaultWhen;
    const canEdit = !!(opts && opts.canEdit);
    const hosts = c.hosts || [];
    if (!hosts.length) {
      return `<div class="ko-empty"><p>` + (canEdit
        ? "Tessera agrees with every value you have set by hand. When you correct a claim on a device's ledger and Tessera, left to itself, would still conclude otherwise, the device is listed here with the rules behind its answer, and you can report it."
        : "Tessera agrees with every value set by hand. When an operator corrects a claim on a device's ledger and Tessera, left to itself, would still conclude otherwise, the device is listed here with the rules behind its answer.") + `</p>` +
        `<a class="button" href="#devices">Open all devices</a></div>`;
    }
    const ranks = (c.rules || []).map((r) => { const t = rankText(r); return `<li><b class="ko-target">${esc(t.who)}</b> ${esc(t.line)}</li>`; }).join("");
    return `<section class="ko-section" aria-labelledby="cor-hosts-h"><h2 id="cor-hosts-h">Devices where Tessera disagrees with ${canEdit ? "you" : "the operator"}</h2>` +
      `<p class="list-count">${plural(hosts.length, "device", "devices")}, ${plural(c.overrides || 0, "value", "values")} set by hand.</p>` +
      `<p class="ko-note">${esc(REPORT_NOTE)}</p>` +
      `<ul class="ko-list">${hosts.map((h) => correctionHostHTML(h, when, canEdit)).join("")}</ul></section>` +
      `<section class="ko-section" aria-labelledby="cor-rules-h"><h2 id="cor-rules-h">Rules most often overridden</h2>` +
      `<ol class="sees-rank">${ranks}</ol></section>`;
  }

  root.TesseraSees = {
    SOURCES, STATES, SIGNALS, CHANGE, CORRECTION_LABELS, REPORT_NOTE,
    humanize, sourceInfo, subject, sourceState, trendText, sourceModel, sourceNames, warnings, sourcesHTML,
    blocked, firedRules, deadGroups, cannotSeeHTML, coverageHTML,
    attrLabel, overrideText, reportURL, reportLinksHTML, rankText, correctionsHTML,
  };
})(typeof window !== "undefined" ? window : globalThis);
