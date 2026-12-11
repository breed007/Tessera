// The changes view and the top bar's "since you last looked" sentence
// (docs/design-2.0.md §5 and §7, milestone U4).
//
// This file holds what can be decided without a page: the sentence, the
// words for each change, and the HTML for the grouped list. app.js fetches
// the summary, wires the buttons and marks the view seen.
// jstest/changes.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));
  const num = (n) => Number(n || 0).toLocaleString("en-US");
  const plural = (n, one, many) => `${num(n)} ${n === 1 ? one : many}`;

  // The order the groups are shown in, as the API sends them.
  const GROUPS = ["appeared", "left", "returned", "changed", "moved", "disagree", "findings", "collectors", "kept_out"];

  // Collector kinds that are trouble; a recovery is good news and does not
  // count toward the top bar's warnings.
  const COLLECTOR_TROUBLE = ["collector_collapsed", "collector_unreachable", "collector_partial", "collector_accepted", "collector_flapping"];

  const COLLECTORS = {
    unifi: "The UniFi controller",
    proxmox: "The Proxmox poller",
    "dhcp-leases": "The DHCP lease reader",
    dns: "The DNS reader",
    active: "The active sweep",
    passive: "Packet capture",
  };
  const collectorName = (n) => COLLECTORS[n] || `The ${n} collector`;

  const REACH = { "no-probe": "kept out of probing", "no-alert": "kept out of alerts", hidden: "hidden" };

  // A group's count split into single events and batches reported together.
  function batchesOf(g) {
    return (g.items || []).filter((it) => it.count > 0);
  }
  function singleCount(g) {
    return g.count - batchesOf(g).reduce((n, b) => n + b.count, 0);
  }

  // phrase is one part of the top bar's sentence for a group, or "" when the
  // group has nothing worth a phrase. first is true for the opening phrase,
  // which names what is counted.
  function phrases(g, first) {
    const n = singleCount(g);
    // The device phrases count devices, not events: one device that changed
    // four times is "1 changed". An older server sends no devices count.
    const d = n && typeof g.devices === "number" ? g.devices : n;
    const dev = (k) => (first ? (k === 1 ? " device" : " devices") : "");
    const out = [];
    switch (g.group) {
      case "appeared": if (d) out.push(`${num(d)}${dev(d)} appeared`); break;
      case "left":
        if (d) out.push(`${num(d)}${dev(d)} left`);
        for (const b of batchesOf(g)) out.push(`${num(b.count)}${out.length || !first ? "" : dev(b.count)} ${b.cause === "returned" ? "came back" : "left"} together`);
        break;
      case "returned":
        if (d) out.push(`${num(d)}${dev(d)} came back`);
        for (const b of batchesOf(g)) out.push(`${num(b.count)}${out.length || !first ? "" : dev(b.count)} came back together`);
        break;
      case "changed": if (d) out.push(`${num(d)}${dev(d)} changed`); break;
      case "moved": if (d) out.push(`${num(d)}${dev(d)} moved`); break;
      case "disagree": if (n) out.push(plural(n, "new disagreement", "new disagreements")); break;
      case "findings": if (n) out.push(plural(n, "new finding", "new findings")); break;
      case "collectors": {
        const t = COLLECTOR_TROUBLE.reduce((s, k) => s + ((g.kinds || {})[k] || 0), 0);
        if (t) out.push(plural(t, "collector warning", "collector warnings"));
        break;
      }
      case "kept_out": if (n) out.push(plural(n, "exclusion change", "exclusion changes")); break;
    }
    return out;
  }

  // lead is how the sentence opens for the summary's window.
  function lead(sum) {
    const w = sum.window || {};
    if (w.basis === "last_looked") return "Since you last looked";
    if (w.basis === "first_visit") return "In the last 7 days";
    return "In this period";
  }

  // sentence returns the top bar's sentence as parts: the lead, the phrases
  // (each linking to its group), and how many changes the phrases leave out.
  // It returns null when nothing changed, so the bar stays quiet.
  function sentence(sum, maxPhrases) {
    maxPhrases = maxPhrases || 3;
    const parts = [];
    for (const name of GROUPS) {
      const g = (sum.groups || []).find((x) => x.group === name);
      if (!g || !g.count) continue;
      for (const text of phrases(g, parts.length === 0)) parts.push({ group: name, text });
    }
    if (!parts.length) return null;
    const kept = parts.slice(0, maxPhrases);
    return { lead: lead(sum), phrases: kept, more: parts.length - kept.length };
  }

  // join lists phrases the way a sentence does: "a, b, and c".
  function join(items) {
    if (items.length <= 1) return items.join("");
    if (items.length === 2) return `${items[0]} and ${items[1]}`;
    return `${items.slice(0, -1).join(", ")}, and ${items[items.length - 1]}`;
  }

  // sentenceText is the sentence as plain text, for a label or a test.
  function sentenceText(sum) {
    const s = sentence(sum);
    if (!s) return "";
    const items = s.phrases.map((p) => p.text);
    if (s.more) items.push(s.more === 1 ? "1 other change" : `${num(s.more)} other changes`);
    return `${s.lead}: ${join(items)}.`;
  }

  // sentenceHTML is the top bar's sentence with each phrase a link into the
  // changes view, or a quiet line when nothing changed.
  function sentenceHTML(sum) {
    const s = sentence(sum);
    if (!s) {
      const w = (sum && sum.window) || {};
      return `<span class="quiet">${w.basis === "first_visit" ? "Nothing changed in the last 7 days." : "Nothing new since you last looked."}</span>`;
    }
    const link = (href, text) => `<a href="${esc(href)}">${esc(text)}</a>`;
    const items = s.phrases.map((p) => link(`#changes?group=${p.group}`, p.text));
    if (s.more) items.push(link("#changes", s.more === 1 ? "1 other change" : `${num(s.more)} other changes`));
    return `${esc(s.lead)}: ${join(items)}.`;
  }

  // ago says how long before now a time was, in words.
  function ago(iso, now) {
    const t = Date.parse(iso);
    if (!t || iso.startsWith("0001")) return "";
    const s = Math.max(0, Math.round(((now || Date.now()) - t) / 1000));
    if (s < 60) return "just now";
    const m = Math.round(s / 60);
    if (m < 60) return m === 1 ? "a minute ago" : `${m} minutes ago`;
    const h = Math.round(m / 60);
    if (h < 24) return h === 1 ? "an hour ago" : `${h} hours ago`;
    const d = Math.round(h / 24);
    return d === 1 ? "yesterday" : `${d} days ago`;
  }

  // deviceName is what an item calls its device: the name the operator or a
  // source gave it, else its model or maker, else its address.
  function deviceName(it) {
    const d = it.device;
    if (d) return d.name || d.model || d.vendor || d.ip || "Unnamed device";
    if (it.target) return it.target;
    const sid = String(it.stable_id || "");
    return sid.replace(/^(mac|ip):/, "") || "A device";
  }

  // describe returns the words for one change: the device it names (linked
  // when the device is still there to open) and the rest of the sentence.
  function describe(it) {
    const d = it.device;
    const where = d && d.ip ? ` at ${d.ip}` : "";
    const kindName = d && (d.device_class || d.model) ? `, ${d.device_class || d.model}` : "";
    const was = (what) => (it.old ? `changed its ${what} from ${it.old} to ${it.new}` : `now has the ${what} ${it.new}`);
    switch (it.kind) {
      case "new_device": return { subject: true, text: `appeared${where}${kindName}.` };
      case "device_offline": return { subject: true, text: "went offline." };
      case "device_online": return { subject: true, text: `came back${where}.` };
      case "ip_changed": return { subject: true, text: `moved from ${it.old} to ${it.new}.` };
      case "kind_changed": return { subject: true, text: it.old ? `was a ${it.old}, now a ${it.new}.` : `is now known as a ${it.new}.` };
      case "model_changed": return { subject: true, text: `${was("model")}.` };
      case "os_changed": return { subject: true, text: `${was("operating system")}.` };
      case "name_changed": return { subject: true, text: it.old ? `was called ${it.old}.` : "got its name." };
      case "conflict": return { subject: true, text: `has sources that disagree: ${it.old} or ${it.new}.` };
      case "risky_service": return { subject: true, text: `has ${it.new} open.` };
      case "collector_collapsed": return { subject: false, text: `${collectorName(it.target)} reported ${num(it.new)} devices, usually ${it.old}. Tessera is not marking the others offline while this lasts.` };
      case "collector_unreachable": return { subject: false, text: `${collectorName(it.target)} could not be read. Devices only it reports are not marked offline.` };
      case "collector_partial": return { subject: false, text: `${collectorName(it.target)} was read only in part. Devices from the unread part are not marked offline.` };
      case "collector_recovered": return { subject: false, text: `${collectorName(it.target)} recovered and reported ${num(it.new)} devices.` };
      case "collector_accepted": return { subject: false, text: `${collectorName(it.target)} has reported about ${num(it.new)} devices for long enough that Tessera now treats that as its usual count.` };
      case "collector_flapping": return { subject: false, text: `${collectorName(it.target)} keeps failing and recovering. Its changes are not listed one by one until it is steady.` };
      case "collector_steady":
        if (it.new === "unreachable") return { subject: false, text: `${collectorName(it.target)} stopped flapping and still cannot be read.` };
        if (it.new === "collapsed") return { subject: false, text: `${collectorName(it.target)} stopped flapping and still reports fewer devices than usual.` };
        return { subject: false, text: `${collectorName(it.target)} stopped flapping and is working again.` };
      case "exclusion_added":
        if (it.old === "controller") return { subject: false, text: `The controller declared a honeypot at ${it.target}. Tessera keeps it out of probing.` };
        if (it.old === "suggested") return { subject: false, text: `Tessera suspects a decoy at ${it.target}. Approve or dismiss it under Exclusions.` };
        return { subject: false, text: `${it.target} is now ${REACH[it.new] || it.new}.` };
      case "exclusion_approved": return { subject: false, text: `The suspected decoy at ${it.target} is now kept out of probing.` };
      case "exclusion_removed": return { subject: false, text: `${it.target} is no longer ${REACH[it.new] || it.new}.` };
      case "exclusion_ended": return { subject: false, text: `The exclusion on ${it.target} was ended early; it is no longer ${REACH[it.new] || it.new}.` };
      case "exclusion_renewed": return { subject: false, text: `The exclusion on ${it.target} was renewed; it is ${REACH[it.new] || it.new} again.` };
      case "exclusion_expired": return { subject: false, text: `The exclusion on ${it.target} expired; it is no longer ${REACH[it.new] || it.new}.` };
    }
    return { subject: !!it.stable_id, text: it.message || it.kind };
  }

  // batchText is the one line a batch of events reported together reads as.
  function batchText(b) {
    switch (b.cause) {
      case "held": return `${plural(b.count, "device", "devices")} left together. A collector stopped reporting them while it was collapsed or unreachable, and they were still gone when Tessera stopped waiting.`;
      case "catch_up": return `${plural(b.count, "device was", "devices were")} found gone after a long gap without a check, such as Tessera being stopped.`;
      case "returned": return `${plural(b.count, "device", "devices")} came back together after being reported gone.`;
    }
    return `${plural(b.count, "change", "changes")} reported together.`;
  }

  // heading is a group's heading: the count in a sentence.
  function heading(g) {
    const n = g.count;
    switch (g.group) {
      case "appeared": return `${plural(n, "device", "devices")} appeared`;
      case "left": return `${plural(n, "device", "devices")} went offline`;
      case "returned": return `${plural(n, "device", "devices")} came back`;
      case "changed": return `${plural(n, "change", "changes")} to what devices are`;
      case "moved": return `${plural(n, "device", "devices")} moved to another address`;
      case "disagree": return `Sources disagree in ${plural(n, "new case", "new cases")}`;
      case "findings": return plural(n, "new finding", "new findings");
      case "collectors": return `${plural(n, "change", "changes")} in how the collectors are doing`;
      case "kept_out": return plural(n, "change to what Tessera keeps out", "changes to what Tessera keeps out");
    }
    return plural(n, "change", "changes");
  }

  // itemHTML is one change as a list item. A device still there to open is
  // a button that opens its ledger.
  function itemHTML(it, now) {
    const when = ago(it.at, now);
    const time = when ? ` <time datetime="${esc(it.at)}">${esc(when)}</time>` : "";
    const d = describe(it);
    const family = it.device && /^(infra|compute|personal|media|things|periph)$/.test(it.device.family) ? it.device.family : "unknown";
    const fam = it.device ? `<span class="tile f-${family}" aria-hidden="true"></span>` : `<span class="chg-dot" aria-hidden="true"></span>`;
    const open = (label) => `<button type="button" class="chg-dev" data-id="${esc(it.device.stable_id)}">${esc(label)}</button>`;
    let subject = "", after = "";
    if (d.subject) subject = (it.device ? open(deviceName(it)) : `<b>${esc(deviceName(it))}</b>`) + " ";
    // Not about a device as such (an exclusion), but one is there: offer it.
    else if (it.device) after = " " + open(`Open ${deviceName(it)}`);
    // An exclusion's change links to the exclusions it concerns.
    if (/^exclusion_/.test(it.kind || "") && it.target) {
      after += ` <a class="chg-link" href="#exclusions?q=${encodeURIComponent(it.target)}">See the exclusions for ${esc(it.target)}</a>`;
    }
    return `<li class="chg">${fam}<p>${subject}${esc(d.text)}${after}${time}</p></li>`;
  }

  // batchHTML is a batch as one item, with its members behind a disclosure.
  function batchHTML(b, now, groupName) {
    const when = ago(b.recorded_at, now);
    const members = (b.members || []).map((m) => itemHTML(m, now)).join("");
    const rest = b.count - (b.members || []).length;
    const more = rest > 0 ? `<button type="button" class="button quiet chg-more" data-group="${esc(groupName)}" data-cause="${esc(b.cause)}" data-batch="${esc(b.batch)}" data-offset="${(b.members || []).length}">Show ${num(Math.min(rest, 50))} more</button>` : "";
    return `<li class="chg batch"><span class="chg-dot" aria-hidden="true"></span><div><p>${esc(batchText(b))}${when ? ` <time datetime="${esc(b.recorded_at)}">${esc(when)}</time>` : ""}</p>` +
      `<details><summary>${b.count === 1 ? "Show the device" : `Show the ${num(b.count)} devices`}</summary><ul class="chg-list">${members}</ul>${more}</details></div></li>`;
  }

  // groupHTML is one group: its heading, its items and a button for the rest.
  function groupHTML(g, now) {
    const id = `chg-${g.group}`;
    const items = (g.items || []).map((it) => (it.count > 0 ? batchHTML(it, now, g.group) : itemHTML(it, now))).join("");
    const shown = (g.items || []).filter((it) => !(it.count > 0) && it.kind !== "exclusion_expired").length;
    const more = g.more > 0 ? `<button type="button" class="button quiet chg-more" data-group="${esc(g.group)}" data-cause="" data-batch="" data-offset="${shown}">Show ${num(Math.min(g.more, 50))} more</button>` : "";
    return `<section class="chg-group" aria-labelledby="${id}"><h2 id="${id}" tabindex="-1">${esc(heading(g))}</h2><ul class="chg-list">${items}</ul>${more}</section>`;
  }

  // RANGES are the windows the view offers.
  const RANGES = [
    { id: "last", label: "Since you last looked" },
    { id: "24h", label: "Last 24 hours" },
    { id: "7d", label: "Last 7 days" },
    { id: "30d", label: "Last 30 days" },
  ];

  // intro is the line under the heading: which window this is, and when the
  // user last looked.
  function intro(sum, range, fmt) {
    const w = sum.window || {};
    const looked = sum.last_looked ? (fmt ? fmt(sum.last_looked) : sum.last_looked) : "";
    if (w.basis === "last_looked") return `Changes since you last looked ${looked}.`;
    if (w.basis === "first_visit") return "This is your first look, so these are the changes from the last 7 days.";
    const r = RANGES.find((x) => x.id === range);
    return `Changes in the ${r ? r.label.toLowerCase() : "chosen period"}.` + (looked ? ` You last looked ${looked}.` : "");
  }

  // emptyHTML says nothing changed and what to do next.
  function emptyHTML(sum, range) {
    const w = sum.window || {};
    if (w.basis === "last_looked") {
      return `<div class="chg-empty"><p>Nothing changed since you last looked. Tessera lists devices appearing, leaving and changing here as its collectors report them.</p>` +
        `<button type="button" class="button" data-range="7d">Show the last 7 days</button></div>`;
    }
    if (range !== "30d") {
      return `<div class="chg-empty"><p>Nothing changed in this period.</p><button type="button" class="button" data-range="30d">Show the last 30 days</button></div>`;
    }
    return `<div class="chg-empty"><p>Nothing changed in the last 30 days. If you expected changes, check that the collectors are running.</p></div>`;
  }

  // viewHTML is the list of groups, or the empty state.
  function viewHTML(sum, range, now) {
    const groups = GROUPS.map((n) => (sum.groups || []).find((g) => g.group === n)).filter((g) => g && g.count);
    if (!groups.length) return emptyHTML(sum, range);
    return groups.map((g) => groupHTML(g, now)).join("");
  }

  // shouldMarkSeen reports whether showing this summary means the user has
  // seen everything since they last looked: the window reaches back at least
  // that far.
  function shouldMarkSeen(sum) {
    const w = sum.window || {};
    if (w.basis === "last_looked" || w.basis === "first_visit") return true;
    if (!sum.last_looked) return Date.parse(w.since) <= Date.now() - 7 * 24 * 3600 * 1000;
    return Date.parse(w.since) <= Date.parse(sum.last_looked);
  }

  root.TesseraChanges = {
    GROUPS, RANGES, sentence, sentenceText, sentenceHTML, describe, deviceName, batchText, heading,
    itemHTML, batchHTML, groupHTML, viewHTML, emptyHTML, intro, ago, shouldMarkSeen, join, collectorName,
  };
})(typeof window !== "undefined" ? window : globalThis);
