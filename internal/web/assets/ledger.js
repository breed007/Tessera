// The device ledger: the device page that leads with evidence
// (docs/design-2.0.md §6). Every claim Tessera makes about a device says which
// source saw it, when, and how sure it was, and a disagreement is a sentence at
// the top rather than a badge.
//
// This file holds what can be decided without a page: the words for sources
// and claims, the "why" line for each claim, the disagreement sentences, and
// the HTML for the read-only parts of the ledger. app.js adds the actions and
// wires them. jstest/ledger.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  // Short names for observation sources, for lists and tables.
  const SOURCE_LABELS = {
    unifi: "UniFi controller",
    proxmox: "Proxmox API",
    fingerbank: "Fingerbank",
    dhcp_leases: "DHCP leases",
    dns: "DNS records",
    passive_arp: "ARP",
    passive_dhcp: "DHCP",
    passive_mdns: "mDNS",
    passive_ssdp: "SSDP",
    passive_netbios: "NetBIOS",
    passive_tls_sni: "TLS traffic",
    active_icmp: "Ping",
    active_arp: "ARP probe",
    active_tcp: "TCP probe",
    active_udp: "UDP probe",
    active_tcp_behavior: "TCP behavior",
    active_rdns: "Reverse DNS",
    active_snmp: "SNMP",
    active_mdns: "mDNS query",
    active_media: "AirPlay or Cast probe",
    active_ntlm: "NTLM challenge",
    active_proxmox_ve: "Proxmox VE login page",
    active_esphome: "ESPHome events",
    active_ssdp: "SSDP search",
    active_ssh_hostkey: "SSH host key",
    active_tls_cert: "TLS certificate",
    inferred: "Inference",
    reconcile: "Earlier conclusion",
    manual: "You",
    oui_registry: "Hardware-address registry",
  };

  // The same sources as they read inside a sentence ("from …").
  const SOURCE_PHRASE = {
    unifi: "the UniFi controller",
    proxmox: "the Proxmox API",
    fingerbank: "Fingerbank",
    dhcp_leases: "the DHCP lease table",
    dns: "DNS records",
    passive_arp: "ARP traffic",
    passive_dhcp: "its DHCP requests",
    passive_mdns: "its mDNS announcements",
    passive_ssdp: "its SSDP announcements",
    passive_netbios: "its NetBIOS name",
    passive_tls_sni: "its TLS traffic",
    active_icmp: "a ping",
    active_arp: "an ARP probe",
    active_tcp: "a TCP probe",
    active_udp: "a UDP probe",
    active_tcp_behavior: "how it answers on closed ports",
    active_rdns: "reverse DNS",
    active_snmp: "SNMP",
    active_mdns: "an mDNS query",
    active_media: "its AirPlay or Cast answer",
    active_ntlm: "its NTLM challenge",
    active_proxmox_ve: "its Proxmox VE login page",
    active_esphome: "its ESPHome events",
    active_ssdp: "an SSDP search",
    active_ssh_hostkey: "its SSH host key",
    active_tls_cert: "its TLS certificate",
    inferred: "inference",
    reconcile: "an earlier conclusion",
    manual: "you",
    oui_registry: "the hardware-address registry",
  };

  const sourceLabel = (s) => SOURCE_LABELS[s] || s;
  const sourcePhrase = (s) => SOURCE_PHRASE[s] || s;

  const CLAIM_LABEL = {
    kind: "Kind", model: "Model", vendor: "Maker", os: "Operating system", firmware: "Firmware",
    identity: "Identity", name: "Name", address: "Address",
  };
  // What a claim is about, inside a sentence.
  const CLAIM_NOUN = {
    kind: "what it is", model: "its model", vendor: "its maker", os: "its operating system",
    firmware: "its firmware", identity: "its identity", name: "its name", address: "its address",
  };

  const IDENTITY_WHAT = {
    mac: "Its hardware address",
    udn: "The UPnP device identifier it publishes",
    hap: "The HomeKit identifier it publishes",
    sshfp: "The fingerprint of its SSH host key",
    tlsfp: "The fingerprint of its self-signed TLS certificate",
  };

  const ADDRESS_STATE = {
    active: "In use now",
    stale: "Not seen lately",
    reserved: "Reserved",
    free: "No longer held",
  };

  function fmtDay(t) {
    if (!t || String(t).startsWith("0001")) return "";
    const d = new Date(t);
    if (isNaN(d)) return "";
    return d.toLocaleDateString("en-US", { year: "numeric", month: "short", day: "numeric" });
  }

  // join lists words as a sentence does: "a", "a and b", "a, b and c".
  function join(words) {
    if (words.length < 2) return words.join("");
    return words.slice(0, -1).join(", ") + " and " + words[words.length - 1];
  }

  const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : s);

  // few names up to three sources and counts the rest, so a device every
  // collector has seen does not get a paragraph.
  function few(words) {
    if (words.length <= 3) return join(words);
    const more = words.length - 2;
    return `${words.slice(0, 2).join(", ")} and ${more} other sources`;
  }

  // agreeingSources returns the distinct sources that back the held value,
  // the one it is held "by" excluded.
  function confirmers(c) {
    const seen = new Set([c.by]);
    const out = [];
    for (const s of c.sources || []) {
      if (s.agrees && !seen.has(s.source)) { seen.add(s.source); out.push(s.source); }
    }
    return out;
  }

  // claimValue is the value as the ledger shows it.
  function claimValue(c) {
    if (!c.value) return "";
    if (c.kind === "os" && c.detail) return c.value + " " + c.detail;
    if (c.kind === "identity" && c.detail && c.detail !== "mac" && c.detail !== "ip") {
      return c.value.slice(c.detail.length + 1);
    }
    return c.value;
  }

  // emptyWhy says what Tessera has when it holds no value, without guessing.
  function emptyWhy(c, ctx) {
    switch (c.kind) {
      case "kind": return "No source has said what it is, and no rule matched what Tessera has.";
      case "model": return "No source has named its model.";
      case "os": return "No source has said what it runs.";
      case "name": return "No source has named it.";
      case "firmware": return "No source has reported its firmware.";
      case "vendor": {
        const ifs = (ctx && ctx.interfaces) || [];
        if (!ifs.length) return "Tessera has not seen its hardware address, so it cannot read the maker from it.";
        if (ifs.every((i) => i.is_randomized)) return "Its hardware address is randomized, so the maker cannot be read from it.";
        return "Its hardware address is not in the registry.";
      }
    }
    return "";
  }

  // whyLine is the plain-language reason for a claim (design §6): where the
  // value came from, what confirms it, and how recent the evidence is.
  function whyLine(c, ctx) {
    if (!c.value) return emptyWhy(c, ctx);
    const last = fmtDay(c.last_seen);
    const others = confirmers(c).map(sourcePhrase);
    const also = others.length ? `, confirmed by ${few(others)}` : "";

    if (c.kind === "identity") {
      const since = fmtDay(c.first_seen);
      const seenBy = few([...new Set((c.sources || []).filter((s) => s.agrees).map((s) => sourcePhrase(s.source)))]);
      if (c.detail === "ip") {
        return "Keyed by its address: Tessera has seen neither a hardware address nor an identifier of its own, so a new address will look like a new device." +
          (since ? ` First seen ${since}.` : "");
      }
      const what = IDENTITY_WHAT[c.detail] || "Its identifier";
      return `${what}${seenBy ? ", seen by " + seenBy : ""}.` + (since ? ` Same device since ${since}.` : "");
    }
    if (c.kind === "address") {
      const state = ADDRESS_STATE[c.detail] || cap(c.detail || "");
      const seenBy = few([...new Set((c.sources || []).map((s) => sourcePhrase(s.source)))]);
      return `${state}.` + (seenBy ? ` Seen by ${seenBy}` + (last ? `, last on ${last}.` : ".") : "");
    }
    if (c.by === "manual") return `You set this${last ? " on " + last : ""}.`;
    if (c.by === "inferred") {
      return "Inferred from what Tessera has seen; no source states it directly." +
        (c.rules && c.rules.length ? " The rules that matched are listed." : "");
    }
    if (c.by === "oui_registry") return "The maker registered for its hardware address.";
    if (c.by === "reconcile") return "An earlier conclusion, kept after the evidence for it was compacted.";
    // A held value whose source the log no longer shows (compacted, or
    // recorded under a key this read does not cover): say that, never
    // "From undefined".
    if (!c.by) return "Tessera holds this value, but the record of which source said it is gone.";
    return `From ${sourcePhrase(c.by)}${also}.` + (last ? ` Last said on ${last}.` : "");
  }

  // otherAnswers lists what disagreeing sources said, for a claim with no
  // open conflict (a name given differently by DHCP and mDNS, say).
  function otherAnswers(c) {
    const out = [];
    const seen = new Set();
    for (const s of c.sources || []) {
      if (s.agrees || seen.has(s.value)) continue;
      seen.add(s.value);
      out.push({ value: s.value, sources: (c.sources || []).filter((x) => !x.agrees && x.value === s.value).map((x) => x.source) });
    }
    return out;
  }

  // conflicts returns the claims with an open disagreement, the ones about
  // what the device is first.
  function conflicts(claims) {
    return (claims || []).filter((c) => c.conflict).sort((a, b) => Number(b.conflict.identity) - Number(a.conflict.identity));
  }

  // conflictSentence states one disagreement in words: who said what, and
  // which answer Tessera shows.
  function conflictSentence(c) {
    const f = c.conflict;
    const shown = c.value ? ` Tessera shows “${claimValue(c)}”.` : "";
    const subject = c.kind === "kind" ? "it is" : `${CLAIM_NOUN[c.kind] || c.kind} is`;
    return `According to ${sourcePhrase(f.source_a)}, ${subject} “${f.value_a}”; according to ${sourcePhrase(f.source_b)}, “${f.value_b}”.${shown}`;
  }

  // conflictTitle is the lead of the disagreement note.
  function conflictTitle(list) {
    if (list.length === 1) return `Two sources disagree about ${CLAIM_NOUN[list[0].kind] || list[0].kind}.`;
    return `Sources disagree about ${list.length} things.`;
  }

  // confLabel words a confidence, so the meter is never the only carrier: a
  // strong signal is high, two or more agreeing weak signals are medium, a
  // lone hint is low.
  function confLabel(conf) { return conf >= 70 ? "high" : conf >= 40 ? "medium" : "low"; }

  // confidenceHtml is the confidence line for a claim with a value. An
  // operator's own value reads as theirs. A zero says why there is no meter:
  // a source's figure fades as its evidence ages (it is not a guess that got
  // worse), and an inferred kind whose figure is not kept shows none rather
  // than borrowing another claim's.
  function confidenceHtml(c) {
    if (c.by === "manual") return `<span class="conf-words">Set by you</span>`;
    if (c.confidence) return meter(c.confidence);
    if (c.by === "inferred") return `<span class="conf-words">No confidence figure for this inference</span>`;
    return `<span class="conf-words">Confidence has faded: the evidence is old</span>`;
  }

  function meter(n) {
    const v = Math.max(0, Math.min(100, Math.round(n)));
    return `<span class="conf-words">${cap(confLabel(v))} confidence</span><span class="meter" role="img" aria-label="Confidence ${v} out of 100" title="Confidence ${v} out of 100"><b style="width:${v}%"></b></span>`;
  }

  // sourceItem is one source behind a claim, as a sentence: what it said
  // (unless the claim is the key it was seen under), whether that differs
  // from what is held, how often, how sure, and when. A list rather than a
  // table, so it reads the same in the narrow column and at phone width.
  function sourceItem(c, s) {
    const said = c.kind === "identity" || c.kind === "address" ? ""
      : ` said “${esc(s.value)}”${s.agrees ? "" : ' <span class="differs">(differs)</span>'},`;
    const times = s.count === 1 ? "once" : `${s.count} times`;
    const when = fmtDay(s.last_seen);
    return `<li><b>${esc(sourceLabel(s.source))}</b>${said} ${times}, confidence ${s.confidence}` +
      (when ? `, last on <time datetime="${esc(s.last_seen)}">${esc(when)}</time>` : "") + `</li>`;
  }

  // claimRow renders one row of the claims table.
  function claimRow(c, ctx, i) {
    const label = c.kind === "address" && i > 0 ? "Earlier address" : CLAIM_LABEL[c.kind] || c.kind;
    const v = claimValue(c);
    const val = v ? `<span class="val">${esc(v)}</span>` : `<span class="val none">Unknown</span>`;
    const conf = v && (c.kind === "kind" || c.kind === "model" || c.kind === "os") ? confidenceHtml(c) : "";
    const rules = c.rules && c.rules.length
      ? `<span class="rules">Rules: ${c.rules.map((r) => `<code class="rule-chip">${esc(r)}</code>`).join(" ")}</span>` : "";
    const other = !c.conflict && c.kind !== "identity" && c.kind !== "address" ? otherAnswers(c) : [];
    const otherLine = other.length
      ? `<span class="why">Also said: ${other.slice(0, 3).map((o) => `“${esc(o.value)}” (${esc(join(o.sources.map(sourceLabel)))})`).join(", ")}${other.length > 3 ? `, and ${other.length - 3} more` : ""}.</span>` : "";
    const flag = c.conflict ? `<span class="disputed">Disputed</span>` : "";
    const meta = conf || flag ? `<span class="meta">${flag}${conf}</span>` : "";
    const n = (c.sources || []).length;
    const srcs = n ? `<details class="sources"><summary>${n === 1 ? "1 source" : n + " sources"}<span class="sr-only"> for ${esc(label.toLowerCase())}</span></summary><ul>${(c.sources || []).map((s) => sourceItem(c, s)).join("")}</ul></details>` : "";
    return `<tr${c.conflict ? ' class="disputed-row"' : ""}><th scope="row">${esc(label)}</th>` +
      `<td>${val}${meta}<span class="why">${esc(whyLine(c, ctx))}</span>${rules}${otherLine}${srcs}</td></tr>`;
  }

  // identified reports whether Tessera can say anything about what the
  // device is.
  function identified(d) {
    const h = d.host || {};
    return Boolean(h.device_class || h.model);
  }

  function title(d) {
    const h = d.host || {};
    if (h.display_name) return h.display_name;
    return identified(d) ? "Unnamed device" : "Not yet identified";
  }

  // whatLine is the one line under the name: kind and model.
  function whatLine(d) {
    const h = d.host || {};
    const parts = [];
    if (h.device_class) parts.push(cap(h.device_class));
    if (h.model && h.model !== h.device_class) parts.push(h.model);
    return parts.join(", ");
  }

  // render returns the read-only ledger: the head, the disagreements, the
  // claims table and, in full mode, what it listens on and its history.
  // opts: { mode: "aside" | "full", titleId, canEdit, extra: html after the
  // disagreements (exclusion notes), actions: html for the action row,
  // conflictActions: claim => html to settle that disagreement, address: the
  // address the ledger was opened from, footer: html after everything }.
  function render(d, opts) {
    opts = opts || {};
    const full = opts.mode === "full";
    const h = d.host || {};
    const claims = d.claims || [];
    const ctx = { interfaces: d.interfaces || [] };
    const addrs = d.addresses || [];
    const primary = addrs[0];
    const offline = primary && primary.state !== "active";
    let addrLine = primary
      ? esc(primary.ip) + (offline && primary.last_seen ? `, not seen since ${esc(fmtDay(primary.last_seen))}` : "")
      : "No address";
    // The floor shows the ledger for the address chosen there, which may be
    // one the device held before.
    if (opts.address && primary && opts.address !== primary.ip) {
      addrLine = `${esc(opts.address)}, now at ${esc(primary.ip)}`;
    }
    const fam = d.family || "unknown";
    const what = whatLine(d);
    const tid = opts.titleId || "ledger-title";
    const settle = opts.conflictActions || (() => "");

    let html = `<p class="addr">${addrLine}</p>` +
      `<h2 id="${esc(tid)}" tabindex="-1">${esc(title(d))}</h2>` +
      `<p class="what"><span class="tile f-${esc(fam)}" aria-hidden="true"></span><span class="what-text">${esc(what || "Kind not known")}</span></p>`;

    const cs = conflicts(claims);
    if (cs.length) {
      html += `<div class="finding" role="note"><b>${esc(conflictTitle(cs))}</b>` +
        (cs.length === 1
          ? `<p>${esc(conflictSentence(cs[0]))}</p>${settle(cs[0])}`
          : `<ul>${cs.map((c) => `<li>${esc(conflictSentence(c))}${settle(c)}</li>`).join("")}</ul>`) +
        `</div>`;
    }
    html += opts.extra || "";

    if (!identified(d)) {
      html += `<p class="note">Tessera has seen this device, but nothing it has heard so far is enough to say what it is. It will not guess.${opts.canEdit ? " If you know, name it." : ""}</p>`;
    }
    html += opts.actions || "";

    const addressClaims = claims.filter((c) => c.kind === "address");
    const rest = claims.filter((c) => c.kind !== "address");
    const shownAddrs = full ? addressClaims : addressClaims.slice(0, 1);
    html += `<h3>${identified(d) ? "Why Tessera thinks so" : "What Tessera has"}</h3>` +
      `<table class="claims ledger-claims"><tbody>` +
      rest.map((c) => claimRow(c, ctx, 0)).join("") +
      shownAddrs.map((c, i) => claimRow(c, ctx, i)).join("") +
      `</tbody></table>`;
    if (!full && addressClaims.length > 1) {
      html += `<p class="note">${addressClaims.length - 1} earlier ${addressClaims.length === 2 ? "address" : "addresses"} in the full ledger.</p>`;
    }

    if (full) {
      const svcs = d.services || [];
      html += `<h3>Listening</h3>` + (svcs.length
        ? `<table class="claims"><tbody>${svcs.map((s) =>
          `<tr><th scope="row">${esc(s.port)}/${esc(s.proto)}</th><td><span class="val">${esc(s.banner || "Open")}</span>` +
          `<span class="why">From ${esc(sourcePhrase(s.source))}${s.last_seen ? ", last on " + esc(fmtDay(s.last_seen)) : ""}.</span></td></tr>`).join("")}</tbody></table>`
        : `<p class="note">No open ports seen.</p>`);
      html += `<h3>History</h3>` + historyList(d);
    }
    return html + (opts.footer || "");
  }

  const CHANGE_WORD = { ip: "Address", firmware: "Firmware", model: "Model", os: "Operating system", device: "Kind", hostname: "Name", service: "Port" };

  // historyList is the device's timeline, newest first, ending with when
  // Tessera first saw it.
  function historyList(d) {
    const items = (d.changes || []).map((c) => {
      const what = c.kind === "service"
        ? `Began listening on ${esc(c.to)}.`
        : `${esc(CHANGE_WORD[c.kind] || cap(c.kind))} changed${c.from ? ` from <b>${esc(c.from)}</b>` : ""} to <b>${esc(c.to)}</b>.`;
      return `<li><time datetime="${esc(c.at)}">${esc(fmtDay(c.at))}</time><span>${what}</span></li>`;
    });
    const h = d.host || {};
    if (h.first_seen && !String(h.first_seen).startsWith("0001")) {
      items.push(`<li><time datetime="${esc(h.first_seen)}">${esc(fmtDay(h.first_seen))}</time><span>First seen.</span></li>`);
    }
    return items.length ? `<ol class="timeline">${items.join("")}</ol>` : `<p class="note">Nothing has changed since Tessera first saw it.</p>`;
  }

  // correction turns what an operator left in an edit form into an annotate
  // request: only the fields they changed, and a field they emptied is
  // cleared, which hands it back to the sources. fields maps an API field
  // (display_name, device_class, model) to [what was shown, what is there
  // now]. Returns null when nothing changed.
  function correction(fields) {
    const body = {};
    const clear = [];
    for (const [k, [was, now]] of Object.entries(fields)) {
      const before = String(was || "").trim();
      const after = String(now || "").trim();
      if (after === before) continue;
      if (after === "") clear.push(k);
      else body[k] = after;
    }
    if (clear.length) body.clear = clear;
    return Object.keys(body).length ? body : null;
  }

  // clearResult is what to tell the operator after a correction was saved.
  // res.cleared counts the rows of theirs a clear removed; when it is zero
  // nothing was handed back (the value came from the sources all along), and
  // saying "handed back" would be false.
  //
  // res.handed_back names the emptied fields that held a value of theirs, so
  // when two were emptied and only one was theirs, each is reported as it is.
  function clearResult(body, res, done) {
    if (!body || !body.clear) return done;
    const fields = [...body.clear];
    const back = res && Array.isArray(res.handed_back)
      ? fields.filter((f) => res.handed_back.includes(f))
      : (Number(res && res.cleared) > 0 ? fields : []);
    const kept = fields.filter((f) => !back.includes(f));
    const onlyClear = Object.keys(body).length === 1;
    // A value set on an identifier other devices share is cleared for all.
    const shared = res && res.cleared_shared ? ". It was set on an identifier other devices share, so it is cleared for them too" : "";
    const named = (fs) => join(fs.map((f) => "the " + (FIELD_NOUN[f] || f.replace(/_/g, " "))));
    const which = fields.length > 1;
    const notYours = kept.length > 1 ? "you had not set them" : "you had not set it";
    if (onlyClear && !back.length) {
      return `Nothing to hand back${which ? " for " + named(kept) : ""}: ${notYours}, so the sources' answer stays`;
    }
    let msg = onlyClear ? "Handed back to the sources" + (kept.length ? ": " + named(back) : "") : done;
    msg += shared;
    if (kept.length) msg += `. Nothing to hand back for ${which || onlyClear ? named(kept) : "the emptied field"}: ${notYours}`;
    return msg;
  }
  // What an emptied edit-form field is, inside a sentence.
  const FIELD_NOUN = { display_name: "name", device_class: "kind", model: "model", os_guess: "operating system" };

  root.TesseraLedger = {
    correction, clearResult,
    SOURCE_LABELS, sourceLabel, sourcePhrase, CLAIM_LABEL, fmtDay, join,
    whyLine, otherAnswers, conflicts, conflictSentence, conflictTitle, claimValue,
    identified, title, render, historyList, confLabel,
  };
})(typeof window !== "undefined" ? window : globalThis);
