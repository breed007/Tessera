// Keeping out: the exclusions and accepted-findings screens, and the words
// every other screen uses when an exclusion takes effect
// (docs/design-2.0.md §5 and §7, milestone U5).
//
// This file holds what can be decided without a page: the wording for each
// reach and origin, what an exclusion covers, the filters, and the HTML for
// both lists and their forms. app.js fetches, wires the buttons and sends
// the writes. jstest/keepout.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const num = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;
  const DAY = 86400000;

  // ── the words ──
  // One set of words for each reach, used by every screen that shows an
  // exclusion taking effect: the mosaic, the lists, the ledger and the
  // changes view. label is how a mark reads; line is what it does.
  const REACH = {
    "no-probe": { label: "Kept out of probing", line: "Tessera sends it nothing, but still hears it and lists it." },
    "no-alert": { label: "Kept out of alerts", line: "Tessera records and lists it, but never alerts on it or puts it up for review." },
    hidden: { label: "Hidden", line: "Tessera leaves it out of lists and exports for viewers, and neither probes it nor alerts on it." },
  };
  const REACHES = ["no-probe", "no-alert", "hidden"];

  // reachLabel is a reach's mark, capitalized for the start of a line or
  // lower case for the middle of a sentence.
  function reachLabel(r, lower) {
    const l = (REACH[r] || { label: r }).label;
    return lower ? l.charAt(0).toLowerCase() + l.slice(1) : l;
  }
  // reachChoice is a reach as an option to choose, explained in one line.
  const reachChoice = (r) => `${reachLabel(r)}: ${(REACH[r] || { line: "" }).line}`;

  // reachesInEffect folds the marks on one device into the reaches that
  // apply: hidden implies the other two, which are independent.
  function reachesInEffect(marks) {
    const set = new Set((marks || []).map((m) => m.reach));
    if (set.has("hidden")) return ["hidden"];
    return ["no-probe", "no-alert"].filter((r) => set.has(r));
  }

  // markText is the one mark a device row carries for its exclusions.
  function markText(marks) {
    const rs = reachesInEffect(marks);
    if (!rs.length) return "";
    if (rs[0] === "hidden") return reachLabel("hidden");
    if (rs.length === 2) return "Kept out of probing and alerts";
    return reachLabel(rs[0]);
  }

  // markWhy is the longer account of a device's exclusions, one per line,
  // for a tooltip or a screen reader.
  function markWhy(marks) {
    return (marks || []).map((m) => {
      const via = m.via === "last-known-address";
      const reason = m.reason ? ": " + m.reason : "";
      return via ? `${reachLabel("no-probe")}${reason}` : `${reachLabel(m.reach)} by exclusion ${m.id} on ${m.target}${reason}`;
    }).join("\n");
  }

  const KIND = { ip: "Address", cidr: "Range", mac: "Hardware address", fqdn: "Host name" };

  // ── IPv4 arithmetic, for a range's size and for finding the ranges that
  // cover an address the operator searched for ──
  function ip4(s) {
    const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(String(s || "").trim());
    if (!m) return null;
    const p = m.slice(1).map(Number);
    if (p.some((x) => x > 255)) return null;
    return ((p[0] << 24) >>> 0) + (p[1] << 16) + (p[2] << 8) + p[3];
  }
  function cidr4(s) {
    const [a, b] = String(s || "").split("/");
    const base = ip4(a), bits = Number(b);
    if (base === null || !/^\d{1,2}$/.test(b || "") || bits > 32) return null;
    return { base, bits, size: 2 ** (32 - bits) };
  }
  function cidrContains(c, addr) {
    const r = cidr4(c), n = ip4(addr);
    if (!r || n === null) return false;
    return Math.floor(n / r.size) === Math.floor(r.base / r.size);
  }

  // kindText names the target's kind, and a range's size.
  function kindText(x) {
    const k = KIND[x.kind] || x.kind;
    if (x.kind === "cidr") {
      const r = cidr4(x.target);
      if (r) return `${k} of ${plural(r.size, "address", "addresses")}`;
    }
    return k;
  }

  // ── dates ──
  function day(iso) {
    const d = new Date(iso);
    if (isNaN(d.getTime())) return "";
    return d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
  }
  // endsText says when an exclusion or acceptance ends, or ended.
  function endsText(iso, now, never) {
    if (!iso) return never || "Never ends";
    const t = Date.parse(iso);
    if (isNaN(t)) return never || "Never ends";
    if (t <= now) return `Ended ${day(iso)}`;
    const days = Math.ceil((t - now) / DAY);
    return `Ends ${day(iso)}, ${days <= 1 ? "within a day" : `in ${days} days`}`;
  }

  // ── origin ──
  const AUTO = "auto_exclude_suspected_decoys";
  // originText says where an exclusion came from, in a sentence.
  function originText(x) {
    const by = x.created_by ? x.created_by.replace(/^token:/, "the API token ") : "";
    const on = x.created_at ? ` on ${day(x.created_at)}` : "";
    switch (x.origin) {
      case "controller": return `Declared as a honeypot by the controller${on}.`;
      case "suggested":
        if (x.state === "pending") return `Suggested by Tessera${on}: it looks like a decoy. It has no effect until you approve it.`;
        if (x.approved_by === AUTO) return `Suggested by Tessera${on} and applied automatically, because automatic decoy exclusions are turned on.`;
        return `Suggested by Tessera${on}, approved by ${x.approved_by || "an operator"}${x.approved_at ? " on " + day(x.approved_at) : ""}.`;
    }
    return `Added by ${by || "an operator"}${on}.`;
  }
  const ORIGINS = [["operator", "Added by people"], ["controller", "From the controller"], ["suggested", "Suggested by Tessera"]];

  // ── what it covers ──
  function deviceRef(c) {
    const name = c.name || c.ip || c.stable_id;
    const at = c.name && c.ip ? ` (${c.ip})` : "";
    const via = c.via === "last-known-address" ? ", only because it holds an address the excluded device last held" : "";
    return `<button type="button" class="ko-dev" data-open="${esc(c.stable_id)}">${esc(name)}</button>${esc(at + via)}`;
  }

  // coversHTML says which devices an exclusion applies to now, or would
  // once approved, and for a target with nothing behind it, what it does
  // anyway.
  function coversHTML(x) {
    if (x.state === "expired") return `<p class="ko-covers">It no longer applies to anything.</p>`;
    const n = x.covers_count || 0;
    const list = x.covers || [];
    const verb = x.state === "pending" ? "Would apply to" : "Applies to";
    let s;
    if (n) {
      s = `${verb} ${plural(n, "device", "devices")}: ${list.map(deviceRef).join(", ")}`;
      if (n > list.length) s += `, and ${num(n - list.length)} more`;
      s += ".";
    } else if (x.kind === "mac") {
      s = "No device with this hardware address is in the inventory now. It applies as soon as one appears.";
    } else if (x.kind === "fqdn") {
      s = "No device is at the addresses this name resolves to now.";
    } else {
      s = x.kind === "cidr" ? "No device is in this range now. It applies to any that appears." : "No device is at this address now. It applies to any that appears.";
    }
    const addrs = (x.addresses || []).length && (x.kind === "mac" || x.kind === "fqdn")
      ? ` <span class="ko-addrs">${x.kind === "fqdn" ? "Resolves to" : "Last held"} ${esc(x.addresses.join(", "))}.</span>` : "";
    return `<p class="ko-covers">${s}${addrs}</p>`;
  }

  // ── filtering and order ──
  // matches reports whether x answers the search q: a word in its target,
  // reason or covered devices, or an address it covers.
  function matches(x, q) {
    q = String(q || "").trim().toLowerCase();
    if (!q) return true;
    if (ip4(q) !== null) {
      if (x.target === q || (x.addresses || []).includes(q)) return true;
      if (x.kind === "cidr" && cidrContains(x.target, q)) return true;
      if ((x.covers || []).some((c) => c.ip === q)) return true;
    }
    const hay = [x.target, x.reason, x.created_by, ...(x.addresses || []), ...(x.covers || []).flatMap((c) => [c.name, c.ip])]
      .filter(Boolean).join(" ").toLowerCase();
    return q.split(/\s+/).every((t) => hay.includes(t));
  }
  function filter(rows, f) {
    f = f || {};
    return (rows || []).filter((x) =>
      (!f.origin || x.origin === f.origin) &&
      (!f.kind || x.kind === f.kind) &&
      (!f.reach || x.reach === f.reach) &&
      matches(x, f.q));
  }

  // SECTIONS are the parts of the list: suggestions waiting for an answer
  // first, then what is in effect, then what has ended.
  const SECTIONS = [
    { state: "pending", title: (n) => `${plural(n, "suggestion", "suggestions")} waiting for you` },
    { state: "active", title: (n) => `${plural(n, "exclusion", "exclusions")} in effect` },
    { state: "expired", title: (n) => `${plural(n, "exclusion", "exclusions")} ended` },
  ];
  function sections(rows) {
    return SECTIONS.map((s) => ({
      ...s,
      rows: rows.filter((x) => x.state === s.state)
        .sort((a, b) => Date.parse(b.created_at || 0) - Date.parse(a.created_at || 0) || b.id - a.id),
    })).filter((s) => s.rows.length);
  }

  // ── the exclusion row ──
  // actionsHTML is what can be done with x by someone who may change it.
  function actionsHTML(x) {
    const id = x.id;
    const label = esc(x.target);
    if (x.origin === "controller") return `<p class="ko-note">Change or remove it on the controller; Tessera follows what the controller declares.</p>`;
    if (x.state === "pending") {
      return `<div class="actions"><button type="button" class="button primary" data-ko="approve" data-id="${id}" aria-label="Approve keeping ${label} out of probing">Approve</button>` +
        `<button type="button" class="button" data-ko="dismiss" data-id="${id}" aria-label="Dismiss the suggestion for ${label}">Dismiss</button></div>`;
    }
    const b = [`<button type="button" class="button" data-ko="edit" data-id="${id}" aria-expanded="false" aria-controls="ko-edit-${id}" aria-label="Edit the exclusion on ${label}">Edit</button>`];
    if (x.state === "active" && x.origin === "operator") b.push(`<button type="button" class="button" data-ko="end" data-id="${id}" aria-label="End the exclusion on ${label} now">End now</button>`);
    b.push(`<button type="button" class="button danger" data-ko="remove" data-id="${id}" aria-label="Remove the exclusion on ${label}">Remove</button>`);
    return `<div class="actions">${b.join("")}</div>`;
  }

  // editFormHTML changes a reason, and for an operator's exclusion its end.
  function editFormHTML(x) {
    const id = x.id;
    const ends = x.origin === "operator"
      ? `<div class="control"><label for="ko-ends-${id}">Ends</label><select class="select" id="ko-ends-${id}" name="ends">` +
        `<option value="">${x.expires_at ? (x.state === "expired" ? "Leave it ended" : "Keep the current end") : "Keep: never ends"}</option>` +
        (x.expires_at ? `<option value="never">Never</option>` : "") +
        [7, 30, 90, 365].map((d) => `<option value="${d}">In ${d} days</option>`).join("") + `</select></div>`
      : "";
    return `<form class="ko-form hidden" id="ko-edit-${id}" data-id="${id}" aria-label="Edit the exclusion on ${esc(x.target)}">` +
      `<div class="control"><label for="ko-reason-${id}">Reason</label><input class="input" type="text" id="ko-reason-${id}" name="reason" maxlength="500" value="${esc(x.reason || "")}"></div>` +
      ends +
      `<p class="ko-error" role="alert"></p>` +
      `<div class="actions"><button type="submit" class="button primary">Save changes</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>`;
  }

  // rowHTML is one exclusion. canEdit adds the actions.
  function rowHTML(x, canEdit, now) {
    const head = `<h3 id="ko-h-${x.id}"><span class="ko-target">${esc(x.target)}</span> <span class="ko-kind">${esc(kindText(x))}</span></h3>`;
    const state = x.state === "pending" ? "Not in effect yet" : x.state === "expired" ? "Ended" : "";
    const effect = `<p class="ko-effect"><b>${esc(reachLabel(x.reach))}.</b> ${esc(REACH[x.reach] ? REACH[x.reach].line : "")}${state && x.state !== "expired" ? ` <span class="ko-state">${state}.</span>` : ""}</p>`;
    const reason = x.reason ? `<p class="ko-reason">${esc(x.reason)}</p>` : `<p class="ko-reason none">No reason given.</p>`;
    const ends = x.origin === "suggested" && !x.expires_at ? "" : ` ${esc(endsText(x.expires_at, now))}.`;
    const meta = `<p class="ko-meta">${esc(originText(x))}${ends}</p>`;
    const acts = canEdit ? actionsHTML(x) + (x.origin !== "controller" && x.state !== "pending" ? editFormHTML(x) : "") : "";
    return `<li class="ko ko-${esc(x.state)}" id="ko-${x.id}" aria-labelledby="ko-h-${x.id}" tabindex="-1">${head}${effect}${reason}${coversHTML(x)}${meta}${acts}</li>`;
  }

  // listHTML is the sections of the list, or the empty state.
  function listHTML(rows, f, canEdit, now) {
    const shown = filter(rows, f);
    if (!(rows || []).length) return emptyHTML(canEdit);
    if (!shown.length) return `<div class="ko-empty"><p>No exclusion matches. Clear the search or choose another filter.</p><button type="button" class="button" data-ko="clear">Show every exclusion</button></div>`;
    return sections(shown).map((s) =>
      `<section class="ko-section" aria-labelledby="ko-s-${s.state}"><h2 id="ko-s-${s.state}">${esc(s.title(s.rows.length))}</h2>` +
      `<ul class="ko-list">${s.rows.map((x) => rowHTML(x, canEdit, now)).join("")}</ul></section>`).join("");
  }

  function emptyHTML(canEdit) {
    return `<div class="ko-empty"><p>Tessera keeps nothing out yet. An exclusion tells it to leave an address, a range, a hardware address or a host name alone: not to probe it, not to alert on it, or to hide it from viewers.</p>` +
      (canEdit ? `<button type="button" class="button primary" data-ko="add">Add an exclusion</button>` : `<p>An operator or admin can add one.</p>`) + `</div>`;
  }

  // introText is the line under the heading.
  function introText(rows) {
    const active = (rows || []).filter((x) => x.state === "active").length;
    const pending = (rows || []).filter((x) => x.state === "pending").length;
    let s = "An exclusion tells Tessera to leave something alone. Kept out of probing means no probes are sent to it at all; Tessera still hears it on the network and from the controller.";
    if (pending) s += ` ${plural(pending, "suggestion is", "suggestions are")} waiting for you.`;
    else if (active) s += ` ${plural(active, "exclusion is", "exclusions are")} in effect.`;
    return s;
  }

  // createFormHTML adds an operator exclusion.
  function createFormHTML() {
    return `<form id="ko-add" class="ko-form hidden" aria-labelledby="ko-add-h">` +
      `<h2 id="ko-add-h">Add an exclusion</h2>` +
      `<div class="control"><label for="ko-target">What to keep out</label><input class="input" type="text" id="ko-target" name="target" required autocomplete="off" spellcheck="false" aria-describedby="ko-target-hint">` +
      `<p class="hint" id="ko-target-hint">An address (192.0.2.10), a range (192.0.2.0/28), a hardware address (00:00:5e:00:53:01) or a host name (printer.example.net). A hardware address follows the device to any address; a host name is looked up again before every sweep.</p></div>` +
      `<fieldset class="reach"><legend>What Tessera should stop doing</legend>` +
      REACHES.map((r, i) => `<label class="check"><input type="radio" name="reach" value="${r}"${i === 0 ? " checked" : ""}> ${esc(reachChoice(r))}</label>`).join("") +
      `</fieldset>` +
      `<div class="control"><label for="ko-reason">Reason</label><input class="input" type="text" id="ko-reason" name="reason" maxlength="500" aria-describedby="ko-reason-hint"><p class="hint" id="ko-reason-hint">One line, shown wherever the exclusion takes effect, so the next person knows why.</p></div>` +
      `<div class="control"><label for="ko-ends">Ends</label><select class="select" id="ko-ends" name="ends"><option value="">Never</option>` +
      [7, 30, 90, 365].map((d) => `<option value="${d}">In ${d} days</option>`).join("") + `</select></div>` +
      `<p class="ko-error" id="ko-add-error" role="alert"></p>` +
      `<div class="actions"><button type="submit" class="button primary">Add exclusion</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>`;
  }

  // filtersHTML is the search and the filters over the list.
  function filtersHTML(f) {
    f = f || {};
    const opt = (v, l, cur) => `<option value="${v}"${cur === v ? " selected" : ""}>${esc(l)}</option>`;
    return `<div class="list-tools" role="search" aria-label="Filter exclusions">` +
      `<div class="control"><label for="ko-q">Find</label><input id="ko-q" class="input" type="search" autocomplete="off" placeholder="Address, range, name or reason" value="${esc(f.q || "")}"></div>` +
      `<div class="control"><label for="ko-f-reach">Effect</label><select id="ko-f-reach" class="select">${opt("", "Every effect", f.reach)}${REACHES.map((r) => opt(r, reachLabel(r), f.reach)).join("")}</select></div>` +
      `<div class="control"><label for="ko-f-kind">Kind</label><select id="ko-f-kind" class="select">${opt("", "Every kind", f.kind)}${Object.entries(KIND).map(([k, l]) => opt(k, l, f.kind)).join("")}</select></div>` +
      `<div class="control"><label for="ko-f-origin">Origin</label><select id="ko-f-origin" class="select">${opt("", "Every origin", f.origin)}${ORIGINS.map(([k, l]) => opt(k, l, f.origin)).join("")}</select></div>` +
      `</div>`;
  }

  // countText is the rail's count for exclusions: those in effect, and the
  // suggestions waiting.
  function countText(rows) {
    const active = (rows || []).filter((x) => x.state === "active").length;
    const pending = (rows || []).filter((x) => x.state === "pending").length;
    return pending ? `${num(active)}, ${num(pending)} to review` : active ? num(active) : "";
  }

  // ── accepted findings ──
  function findingTitle(a) {
    const port = a.port ? `${a.proto}/${a.port}` : "";
    if (a.finding) return a.finding.title + (port ? ` (${port})` : "");
    return port ? `Port ${port}` : "Large attack surface";
  }

  // acceptedRowHTML is one accepted finding. canEdit adds Withdraw.
  function acceptedRowHTML(a, canEdit, now) {
    const key = `${a.stable_id}|${a.proto || ""}|${a.port || 0}`;
    const title = findingTitle(a);
    const dev = a.host
      ? `<button type="button" class="ko-dev" data-open="${esc(a.stable_id)}">${esc(a.host)}</button>${a.ip ? ` (${esc(a.ip)})` : ""}`
      : `${esc(a.stable_id)}, which is no longer in the inventory`;
    const now_ = a.finding
      ? `<p class="ko-covers">On ${dev}. ${esc(a.finding.detail || "")}</p>`
      : `<p class="ko-covers">On ${dev}. ${a.port ? "The port is not open now; the acceptance applies again if it reopens." : "The finding is not present now."}</p>`;
    const by = (a.accepted_by || "").replace(/^token:/, "the API token ");
    const meta = `<p class="ko-meta">Accepted by ${esc(by || "an operator")}${a.accepted_at ? ` on ${esc(day(a.accepted_at))}` : ""}. ${esc(endsText(a.expires_at, now))}.</p>`;
    const reason = a.note ? `<p class="ko-reason">${esc(a.note)}</p>` : `<p class="ko-reason none">No reason given.</p>`;
    const sev = a.finding ? `<span class="ko-sev">${esc(a.finding.severity)} severity</span>` : "";
    const act = canEdit
      ? `<div class="actions"><button type="button" class="button" data-acc="withdraw" data-id="${esc(a.stable_id)}" data-proto="${esc(a.proto || "")}" data-port="${a.port || 0}" aria-label="Withdraw the acceptance of ${esc(title)} on ${esc(a.host || a.stable_id)}">Withdraw acceptance</button></div>`
      : "";
    return `<li class="ko" data-key="${esc(key)}" tabindex="-1"><h2 class="ko-h">${esc(title)} ${sev}</h2>${reason}${now_}${meta}${act}</li>`;
  }

  function acceptedHTML(rows, canEdit, now) {
    if (!(rows || []).length) {
      return `<div class="ko-empty"><p>No findings are accepted. When a finding is intentional, such as a console you reach on purpose, accept it from Security findings with a reason. It then stops counting against the device and stops alerting until you withdraw it or it ends.</p>` +
        `<a class="button" href="#security">Open security findings</a></div>`;
    }
    return `<ul class="ko-list">${rows.map((a) => acceptedRowHTML(a, canEdit, now)).join("")}</ul>`;
  }

  // acceptFormHTML is the inline form to accept one finding, with a reason.
  function acceptFormHTML(idx, title) {
    return `<form class="ko-form accept-form" data-idx="${idx}" aria-label="Accept ${esc(title)}">` +
      `<p class="note">Accepting says this is intentional. The finding stops counting against the device and stops alerting, and it is listed under Accepted findings with your reason.</p>` +
      `<div class="control"><label for="acc-note-${idx}">Reason</label><input class="input" type="text" id="acc-note-${idx}" name="note" required maxlength="500" placeholder="For example: lab console, reachable only from the management network"></div>` +
      `<div class="control"><label for="acc-ends-${idx}">Ends</label><select class="select" id="acc-ends-${idx}" name="ends"><option value="">Never</option>` +
      [7, 30, 90, 365].map((d) => `<option value="${d}">In ${d} days</option>`).join("") + `</select></div>` +
      `<p class="ko-error" role="alert"></p>` +
      `<div class="actions"><button type="submit" class="button primary">Accept finding</button><button type="button" class="button quiet" data-cancel>Cancel</button></div></form>`;
  }

  root.TesseraKeepOut = {
    REACH, REACHES, KIND, ORIGINS, reachLabel, reachChoice, reachesInEffect, markText, markWhy,
    ip4, cidr4, cidrContains, kindText, endsText, originText, coversHTML, matches, filter, sections,
    rowHTML, listHTML, emptyHTML, introText, createFormHTML, editFormHTML, filtersHTML, countText,
    findingTitle, acceptedRowHTML, acceptedHTML, acceptFormHTML,
  };
})(typeof window !== "undefined" ? window : globalThis);
