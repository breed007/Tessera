// The mosaic: a network's address space as a bed of tiles, and the list view
// of the same addresses (docs/design-2.0.md §3, §5).
//
// This file holds what can be decided without a page: tile classes, the words
// a screen reader hears for a tile, keyboard movement across the bed, list
// filtering and sorting, and the HTML for a bed and a rail thumbnail. app.js
// wires it to the page. jstest/mosaic.test.mjs runs it under Node.
"use strict";

(function (root) {
  const esc = (s) => String(s ?? "").replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

  // Seven glazes and the decoy, in legend order. The keys match the API's
  // family values and the f-* tile classes in components.css.
  const FAMILIES = [
    ["infra", "Network infrastructure"],
    ["compute", "Servers, VMs and storage"],
    ["personal", "Computers and phones"],
    ["media", "Media and speakers"],
    ["things", "IoT and VoIP"],
    ["periph", "Printers and cameras"],
    ["unknown", "Not yet identified"],
    ["decoy", "Decoy"],
  ];
  const FAMILY_LABEL = Object.fromEntries(FAMILIES);

  const STATE_LABEL = {
    active: "in use",
    stale: "not seen lately",
    reserved: "reserved",
    free: "free",
    network: "network address",
    broadcast: "broadcast address",
  };

  // Flags in the order a sentence names them. no-alert has no tile mark; it is
  // named in the list and the selection, not on the floor.
  const FLAG_LABEL = {
    decoy: "decoy",
    "no-probe": "kept out of probing",
    conflict: "sources disagree",
    "identity-conflict": "sources disagree about what it is",
    new: "new",
    "no-alert": "kept out of alerts",
    hidden: "hidden device",
  };
  const FLAG_ORDER = ["decoy", "no-probe", "identity-conflict", "conflict", "new", "no-alert", "hidden"];

  const has = (e, f) => (e.flags || []).includes(f);
  const inUse = (e) => e.state === "active" || e.state === "stale" || e.state === "reserved";
  const isEdge = (e) => e.state === "network" || e.state === "broadcast";

  // tileClass returns the classes for one address's tile. Glaze is the
  // family; the tile's condition is its state.
  function tileClass(e) {
    if (isEdge(e)) return "tile free netedge";
    if (!inUse(e)) return "tile free" + (has(e, "no-probe") ? " excluded" : "");
    const fam = e.family || "unknown";
    const c = ["tile", "f-" + fam];
    if (fam === "decoy") c.push("decoy");
    if (e.state === "stale") c.push("stale");
    if (e.state === "reserved") c.push("reserved");
    if (has(e, "no-probe")) c.push("excluded");
    // The chipped corner is for disagreements about what the device is; a
    // disagreement about its name is in the list and the selection only.
    if (has(e, "identity-conflict")) c.push("conflict");
    if (has(e, "new")) c.push("new");
    return c.join(" ");
  }

  function flagWords(e) {
    return FLAG_ORDER.filter((f) => has(e, f))
      .filter((f) => !(f === "conflict" && has(e, "identity-conflict")))
      .map((f) => FLAG_LABEL[f]);
  }

  // tileLabel is what a screen reader hears on a tile: address, name, family,
  // state, then any marks. A hidden device is named only as hidden.
  function tileLabel(e) {
    if (isEdge(e) || !inUse(e)) {
      return [e.ip, STATE_LABEL[e.state] || e.state, ...(has(e, "no-probe") ? [FLAG_LABEL["no-probe"]] : [])].join(", ");
    }
    if (has(e, "hidden") && !e.family) {
      return [e.ip, "hidden device", STATE_LABEL[e.state], FLAG_LABEL["no-probe"]].join(", ");
    }
    const fam = FAMILY_LABEL[e.family || "unknown"] || "";
    // Lower-case the family's first word for the middle of a sentence, but
    // leave an initialism (IoT) alone.
    const famWords = /[A-Z]/.test(fam.split(" ")[0].slice(1)) ? fam : fam.charAt(0).toLowerCase() + fam.slice(1);
    const parts = [e.ip, e.name || "unnamed", famWords, STATE_LABEL[e.state]];
    // The decoy family already says decoy; the flag would repeat it.
    const marks = flagWords(e).filter((w) => !(e.family === "decoy" && w === FLAG_LABEL.decoy));
    return parts.concat(marks).filter(Boolean).join(", ");
  }

  // nextIndex moves through a bed laid out in rows of cols tiles, the way the
  // addresses read: left to right, top to bottom. Left and right run on across
  // row ends; Home and End stay in the row (with Ctrl, the whole bed); Page Up
  // and Page Down move four rows. Unknown keys return null.
  function nextIndex(i, key, n, cols, ctrl) {
    if (n <= 0) return null;
    const vertical = (step, rows) => {
      let j = i;
      for (let k = 0; k < rows; k++) {
        const t = j + step * cols;
        if (t < 0 || t >= n) break;
        j = t;
      }
      return j;
    };
    switch (key) {
      case "ArrowRight": return Math.min(i + 1, n - 1);
      case "ArrowLeft": return Math.max(i - 1, 0);
      case "ArrowDown": return vertical(1, 1);
      case "ArrowUp": return vertical(-1, 1);
      case "PageDown": return vertical(1, 4);
      case "PageUp": return vertical(-1, 4);
      case "Home": return ctrl ? 0 : i - (i % cols);
      case "End": return ctrl ? n - 1 : Math.min(i - (i % cols) + cols - 1, n - 1);
    }
    return null;
  }

  // ── addresses ─────────────────────────────────────────────────────────────
  function ipNum(ip) {
    const p = String(ip || "").split(".");
    if (p.length !== 4) return 0;
    return ((+p[0] << 24) >>> 0) + (+p[1] << 16) + (+p[2] << 8) + +p[3];
  }
  const octets = (ip) => String(ip).split(".");

  // ── the bed ───────────────────────────────────────────────────────────────
  // bedHTML renders entries as one grid: a /24 is 16 rows of 16; a stack of
  // beds continues the rows, with a joint between beds. One tile is in the tab
  // order (focus); arrow keys move within the grid (app.js).
  function bedHTML(entries, opts) {
    const o = opts || {};
    const n = entries.length;
    const cols = Math.min(16, n || 16);
    const multi = !!o.multiBed;
    let labels = "", rows = "";
    for (let r = 0; r * cols < n; r++) {
      const first = entries[r * cols];
      const o4 = octets(first.ip);
      const bedStart = multi && r > 0 && (r * cols) % 256 === 0 ? " bed-start" : "";
      labels += `<span class="bed-label${bedStart}">${multi ? o4[2] + "." + o4[3] : "." + o4[3]}</span>`;
      let cells = "";
      for (let c = 0; c < cols && r * cols + c < n; c++) {
        const i = r * cols + c, e = entries[i];
        cells += `<span role="gridcell" id="tile-${i}" class="${tileClass(e)}" data-i="${i}"` +
          ` tabindex="${i === o.focus ? 0 : -1}" aria-selected="${e.ip === o.selected ? "true" : "false"}"` +
          ` aria-label="${esc(tileLabel(e))}"></span>`;
      }
      rows += `<div role="row" class="bed-row${bedStart}">${cells}</div>`;
    }
    return `<div class="board" style="--cols:${cols}">` +
      `<div class="bed-labels" aria-hidden="true">${labels}</div>` +
      `<div class="bed" role="grid" aria-label="${esc(o.label || "Address map")}" aria-rowcount="${Math.ceil(n / cols)}" aria-colcount="${cols}">${rows}</div>` +
      `</div>`;
  }

  // thumbHTML is a network's thumbnail in the rail. A /24 shows its own
  // tiles; a wider network shows one cell per /24 bed, darker the fuller it is.
  function thumbHTML(map) {
    if (!map) return `<span class="thumb" aria-hidden="true"></span>`;
    if (map.beds > 1 && map.bed_summary) {
      const side = Math.ceil(Math.sqrt(map.beds));
      const cells = map.bed_summary.map((b) => {
        const level = b.in_use === 0 ? "" : b.in_use < 32 ? " l1" : b.in_use < 128 ? " l2" : " l3";
        return `<i class="bed-cell${level}"></i>`;
      }).join("");
      return `<span class="thumb beds" style="--side:${side}" aria-hidden="true">${cells}</span>`;
    }
    const at = new Array(256).fill("<i></i>");
    for (const e of map.entries || []) {
      if (!inUse(e)) continue;
      const pos = +octets(e.ip)[3];
      at[pos] = `<i class="f-${esc(e.family || "unknown")}${e.state === "stale" ? " stale" : ""}"></i>`;
    }
    return `<span class="thumb" aria-hidden="true">${at.join("")}</span>`;
  }

  // ── the list ──────────────────────────────────────────────────────────────
  const SHOW = {
    "in-use": inUse,
    all: (e) => !isEdge(e),
    free: (e) => e.state === "free",
    "kept-out": (e) => !isEdge(e) && has(e, "no-probe"),
    conflict: (e) => has(e, "conflict"),
    new: (e) => has(e, "new"),
  };

  // filterEntries keeps the entries that pass the "show" choice, the family
  // and every word of the search, matched against address, name, kind, model,
  // vendor and MAC.
  function filterEntries(entries, f) {
    const show = SHOW[f.show] || SHOW["in-use"];
    const terms = String(f.q || "").toLowerCase().split(/\s+/).filter(Boolean);
    return entries.filter((e) => {
      if (!show(e)) return false;
      if (f.family && (e.family || "") !== f.family) return false;
      if (!terms.length) return true;
      const hay = [e.ip, e.name, e.device_class, e.model, e.vendor, e.mac].join(" ").toLowerCase();
      return terms.every((t) => hay.includes(t));
    });
  }

  const STATE_RANK = { active: 0, stale: 1, reserved: 2, free: 3, network: 4, broadcast: 4 };
  const SORT_KEY = {
    ip: (e) => ipNum(e.ip),
    name: (e) => (e.name || "").toLowerCase(),
    kind: (e) => (e.device_class || "").toLowerCase(),
    family: (e) => {
      const i = FAMILIES.findIndex(([k]) => k === e.family);
      return i < 0 ? null : i;
    },
    state: (e) => STATE_RANK[e.state] ?? 9,
    vendor: (e) => (e.vendor || "").toLowerCase(),
    mac: (e) => (e.mac || "").toLowerCase(),
    seen: (e) => (e.last_seen ? Date.parse(e.last_seen) : null),
  };

  // sortEntries orders by one column. Empty values go last in either
  // direction, and the address breaks ties, so the order is stable.
  function sortEntries(entries, key, dir) {
    const k = SORT_KEY[key] || SORT_KEY.ip;
    const empty = (v) => v === "" || v === null;
    return entries.slice().sort((a, b) => {
      const va = k(a), vb = k(b);
      if (key !== "ip" && key !== "state") {
        if (empty(va) && !empty(vb)) return 1;
        if (empty(vb) && !empty(va)) return -1;
      }
      if (va < vb) return -dir;
      if (va > vb) return dir;
      return ipNum(a.ip) - ipNum(b.ip);
    });
  }

  // showsTip reports whether a pointer resting on a tile should raise its
  // tooltip: a mouse or a pen hovers, a finger does not. A tap is a press,
  // and with nothing to move off the tile, a tooltip it raised would stay.
  function showsTip(pointerType) {
    return pointerType !== "touch";
  }

  root.TesseraMosaic = {
    FAMILIES, FAMILY_LABEL, STATE_LABEL, FLAG_LABEL,
    tileClass, tileLabel, flagWords, nextIndex, bedHTML, thumbHTML,
    filterEntries, sortEntries, inUse, ipNum, showsTip,
  };
})(typeof window !== "undefined" ? window : globalThis);
