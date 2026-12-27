// Tessera accessibility audit: the checks that run inside the page.
//
// audit.mjs injects this file into each screen it visits and calls
// TesseraAudit.run(). The color math at the top has no DOM dependency, so
// internal/web/jstest/a11y-checks.test.mjs runs it under Node.
//
// These are approximations of the WCAG 2.2 AA success criteria that a script
// can decide on its own. They do not replace a screen reader run; see
// docs/accessibility-2.0.md for what is and is not covered.
"use strict";

(function (root) {
  // ── color math ────────────────────────────────────────────────────────────
  const lin = (c) => {
    c /= 255;
    return c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
  };
  const unlin = (c) => {
    const v = c <= 0.0031308 ? c * 12.92 : 1.055 * Math.pow(c, 1 / 2.4) - 0.055;
    return Math.max(0, Math.min(255, Math.round(v * 255)));
  };

  // luminance is WCAG relative luminance of an opaque [r, g, b].
  function luminance(rgb) {
    return 0.2126 * lin(rgb[0]) + 0.7152 * lin(rgb[1]) + 0.0722 * lin(rgb[2]);
  }

  // ratio is the WCAG contrast ratio of two opaque colors.
  function ratio(a, b) {
    const la = luminance(a), lb = luminance(b);
    return (Math.max(la, lb) + 0.05) / (Math.min(la, lb) + 0.05);
  }

  // over composites a color with alpha (a [r, g, b, a] array, a in 0..1) onto
  // an opaque one.
  function over(top, under) {
    const a = top[3] === undefined ? 1 : top[3];
    return [0, 1, 2].map((i) => top[i] * a + under[i] * (1 - a));
  }

  // Color-vision simulation, Machado, Oliveira and Fernandes (2009), severity
  // 1.0, applied in linear RGB.
  const CVD = {
    protanopia: [[0.152286, 1.052583, -0.204868], [0.114503, 0.786281, 0.099216], [-0.003882, -0.048116, 1.051998]],
    deuteranopia: [[0.367322, 0.860646, -0.227968], [0.280085, 0.672501, 0.047413], [-0.01182, 0.04294, 0.968881]],
    tritanopia: [[1.255528, -0.076749, -0.178779], [-0.078411, 0.930809, 0.147602], [0.004733, 0.691367, 0.3039]],
  };
  function simulate(rgb, kind) {
    const m = CVD[kind];
    if (!m) return rgb.slice(0, 3);
    const l = rgb.slice(0, 3).map(lin);
    return m.map((row) => unlin(Math.max(0, Math.min(1, row[0] * l[0] + row[1] * l[1] + row[2] * l[2]))));
  }

  // deltaE is CIE76 distance in CIELAB (D65). Above about 10 two flat fills
  // read as different colors at a glance; above about 20, unmistakably.
  function lab(rgb) {
    const [r, g, b] = rgb.slice(0, 3).map(lin);
    const x = (0.4124 * r + 0.3576 * g + 0.1805 * b) / 0.95047;
    const y = 0.2126 * r + 0.7152 * g + 0.0722 * b;
    const z = (0.0193 * r + 0.1192 * g + 0.9505 * b) / 1.08883;
    const f = (t) => (t > 216 / 24389 ? Math.cbrt(t) : (24389 / 27 * t + 16) / 116);
    return [116 * f(y) - 16, 500 * (f(x) - f(y)), 200 * (f(y) - f(z))];
  }
  function deltaE(a, b) {
    const p = lab(a), q = lab(b);
    return Math.hypot(p[0] - q[0], p[1] - q[1], p[2] - q[2]);
  }

  // isLarge reports whether text counts as large under WCAG: 24 px, or
  // 18.66 px at bold (700) or heavier.
  function isLarge(px, weight) {
    return px >= 24 || (px >= 18.66 && weight >= 700);
  }

  // ── the page ──────────────────────────────────────────────────────────────
  // Everything below needs a document.

  let canvasCtx = null;
  const colorCache = new Map();
  // parse turns any computed CSS color (rgb(), color(srgb ...), oklab(), a
  // color-mix result) into [r, g, b, a] by letting the browser paint it.
  function parse(css) {
    if (colorCache.has(css)) return colorCache.get(css);
    let out = null;
    const m = /^rgba?\(\s*([\d.]+)[ ,]+([\d.]+)[ ,]+([\d.]+)(?:\s*[,/]\s*([\d.]+%?))?\s*\)$/.exec(css);
    if (m) {
      let a = m[4] === undefined ? 1 : m[4].endsWith("%") ? parseFloat(m[4]) / 100 : parseFloat(m[4]);
      out = [+m[1], +m[2], +m[3], a];
    } else if (css === "transparent") {
      out = [0, 0, 0, 0];
    } else {
      if (!canvasCtx) canvasCtx = new OffscreenCanvas(1, 1).getContext("2d", { willReadFrequently: true });
      canvasCtx.clearRect(0, 0, 1, 1);
      canvasCtx.fillStyle = "#000";
      canvasCtx.fillStyle = css;
      canvasCtx.fillRect(0, 0, 1, 1);
      const d = canvasCtx.getImageData(0, 0, 1, 1).data;
      out = [d[0], d[1], d[2], d[3] / 255];
    }
    colorCache.set(css, out);
    return out;
  }

  const cs = (el, pseudo) => getComputedStyle(el, pseudo || null);

  // srOnly reports whether an element is visually hidden but read out
  // (clipped to a pixel), so it is checked for names but not for contrast.
  function srOnly(el) {
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      const s = cs(n);
      if (s.clipPath === "inset(50%)" || (s.clip && s.clip !== "auto" && /rect\(0(px)?,? 0(px)?,? 0(px)?,? 0(px)?\)/.test(s.clip))) return true;
      const r = n.getBoundingClientRect();
      if (s.position === "absolute" && r.width <= 1 && r.height <= 1 && s.overflow === "hidden") return true;
    }
    return false;
  }

  function visible(el) {
    if (!el.isConnected) return false;
    if (el.checkVisibility && !el.checkVisibility({ visibilityProperty: true })) return false;
    const r = el.getClientRects();
    return r.length > 0;
  }

  function hiddenFromAT(el) {
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) {
      if (n.getAttribute("aria-hidden") === "true") return true;
      if (n.inert) return true;
    }
    return false;
  }

  // describe is a short, stable selector for a finding.
  function describe(el) {
    if (!el || el.nodeType !== 1) return String(el);
    if (el.id) return "#" + el.id;
    const parts = [];
    for (let n = el; n && n.nodeType === 1 && parts.length < 4; n = n.parentElement) {
      let p = n.tagName.toLowerCase();
      if (n.id) { parts.unshift("#" + n.id); break; }
      const cls = [...n.classList].filter((c) => !/^(sel|on|off|hidden)$/.test(c)).slice(0, 2);
      if (cls.length) p += "." + cls.join(".");
      const role = n.getAttribute("role");
      if (role) p += `[role=${role}]`;
      parts.unshift(p);
    }
    return parts.join(" > ");
  }

  // ── accessible names (a practical subset of accname 1.2) ──────────────────
  const NAME_FROM_CONTENT = new Set(["button", "link", "tab", "option", "menuitem", "menuitemcheckbox", "menuitemradio",
    "checkbox", "radio", "switch", "gridcell", "cell", "columnheader", "rowheader", "heading", "treeitem", "tooltip", "row"]);

  function implicitRole(el) {
    const t = el.tagName.toLowerCase();
    switch (t) {
      case "a": return el.hasAttribute("href") ? "link" : "";
      case "button": case "summary": return "button";
      case "select": return el.multiple || el.size > 1 ? "listbox" : "combobox";
      case "textarea": return "textbox";
      case "input": {
        const ty = (el.getAttribute("type") || "text").toLowerCase();
        return { checkbox: "checkbox", radio: "radio", range: "slider", button: "button", submit: "button", reset: "button",
          image: "button", search: "searchbox", hidden: "" }[ty] ?? "textbox";
      }
      case "h1": case "h2": case "h3": case "h4": case "h5": case "h6": return "heading";
      case "img": return el.getAttribute("alt") === "" ? "presentation" : "img";
      case "th": return "columnheader";
      case "td": return "cell";
      case "tr": return "row";
      case "nav": return "navigation";
      case "main": return "main";
      case "aside": return "complementary";
      case "dialog": return "dialog";
      case "table": return "table";
      case "ul": case "ol": return "list";
      case "li": return "listitem";
      case "form": return "form";
      case "fieldset": return "group";
      case "header": return el.closest("main, article, aside, nav, section") ? "" : "banner";
      case "footer": return el.closest("main, article, aside, nav, section") ? "" : "contentinfo";
      case "section": return el.hasAttribute("aria-label") || el.hasAttribute("aria-labelledby") ? "region" : "";
    }
    return "";
  }
  const roleOf = (el) => (el.getAttribute("role") || "").trim().split(/\s+/)[0] || implicitRole(el);

  function textOf(node, depth) {
    if (depth > 12) return "";
    if (node.nodeType === 3) return node.textContent;
    if (node.nodeType !== 1) return "";
    const el = node;
    if (el.getAttribute("aria-hidden") === "true") return "";
    const s = cs(el);
    if (s.display === "none" || s.visibility === "hidden") return "";
    if (el.hasAttribute("aria-label") && el.getAttribute("aria-label").trim()) return " " + el.getAttribute("aria-label") + " ";
    const t = el.tagName.toLowerCase();
    if (t === "img") return " " + (el.getAttribute("alt") || "") + " ";
    if (t === "svg") {
      const title = el.querySelector("title");
      return title ? " " + title.textContent + " " : "";
    }
    if (t === "input" || t === "select" || t === "textarea") return " " + (el.value || "") + " ";
    let out = "";
    const before = s.content && s.content !== "none" && s.content !== "normal" ? s.content : "";
    for (const c of el.childNodes) out += textOf(c, depth + 1);
    const block = s.display !== "inline" && s.display !== "contents";
    return (block ? " " : "") + (before.startsWith('"') ? before.slice(1, -1) : "") + out + (block ? " " : "");
  }

  // nameOf returns { name, from } for an element.
  function nameOf(el) {
    const by = el.getAttribute("aria-labelledby");
    if (by) {
      const n = by.split(/\s+/).map((id) => document.getElementById(id)).filter(Boolean).map((r) => textOf(r, 0)).join(" ");
      if (n.trim()) return { name: n.replace(/\s+/g, " ").trim(), from: "labelledby" };
    }
    const al = el.getAttribute("aria-label");
    if (al && al.trim()) return { name: al.trim(), from: "label" };
    const t = el.tagName.toLowerCase();
    if (t === "input" || t === "select" || t === "textarea") {
      const ty = (el.getAttribute("type") || "").toLowerCase();
      if (["button", "submit", "reset"].includes(ty)) return { name: el.value || (ty === "submit" ? "Submit" : ty === "reset" ? "Reset" : ""), from: "value" };
      const labs = el.labels ? [...el.labels].map((l) => textOf(l, 0)).join(" ").replace(/\s+/g, " ").trim() : "";
      if (labs) return { name: labs, from: "for" };
      if (el.title) return { name: el.title, from: "title" };
      if (el.placeholder) return { name: el.placeholder, from: "placeholder" };
      return { name: "", from: "" };
    }
    if (t === "img") return { name: el.getAttribute("alt") || el.title || "", from: "alt" };
    if (t === "fieldset") {
      const lg = el.querySelector(":scope > legend");
      if (lg) return { name: textOf(lg, 0).replace(/\s+/g, " ").trim(), from: "legend" };
    }
    if (t === "table") {
      const cap = el.querySelector(":scope > caption");
      if (cap) return { name: textOf(cap, 0).replace(/\s+/g, " ").trim(), from: "caption" };
    }
    const role = roleOf(el);
    if (NAME_FROM_CONTENT.has(role) || t === "summary") {
      const n = textOf(el, 0).replace(/\s+/g, " ").trim();
      if (n) return { name: n, from: "content" };
    }
    if (el.title) return { name: el.title, from: "title" };
    return { name: "", from: "" };
  }

  const VALID_ROLES = new Set(("alert alertdialog application article banner blockquote button caption cell checkbox code columnheader " +
    "combobox complementary contentinfo definition deletion dialog directory document emphasis feed figure form generic grid " +
    "gridcell group heading img insertion link list listbox listitem log main marquee math menu menubar menuitem " +
    "menuitemcheckbox menuitemradio meter navigation none note option paragraph presentation progressbar radio radiogroup " +
    "region row rowgroup rowheader scrollbar search searchbox separator slider spinbutton status strong subscript superscript " +
    "switch tab table tablist tabpanel term textbox time timer toolbar tooltip tree treegrid treeitem").split(" "));

  const INTERACTIVE = "a[href], button, input:not([type=hidden]), select, textarea, summary, [role=button], [role=link], " +
    "[role=checkbox], [role=radio], [role=tab], [role=switch], [role=option], [role=menuitem], [role=slider], " +
    "[role=combobox], [role=gridcell][tabindex], [tabindex]:not([tabindex='-1'])";

  // ── background under an element ──────────────────────────────────────────
  // bgUnder composites the backgrounds of an element's ancestors, top down,
  // until one is opaque. It reports complex when a background image or
  // gradient sits in the way, since then no single color is behind the text.
  function bgUnder(el, includeSelf) {
    const layers = [];
    let complex = false;
    let n = includeSelf ? el : el.parentElement;
    for (; n && n.nodeType === 1; n = n.parentElement) {
      const s = cs(n);
      if (s.backgroundImage && s.backgroundImage !== "none" && !n.classList.contains("tile")) complex = true;
      const c = parse(s.backgroundColor);
      if (c[3] > 0) {
        layers.push(c);
        if (c[3] >= 1) break;
      }
    }
    let base = [255, 255, 255];
    for (let i = layers.length - 1; i >= 0; i--) base = over(layers[i], base);
    return { rgb: base.map((v) => Math.round(v)), complex };
  }

  function opacityChain(el) {
    let o = 1;
    for (let n = el; n && n.nodeType === 1; n = n.parentElement) o *= parseFloat(cs(n).opacity || "1");
    return o;
  }

  const disabled = (el) => !!el.closest(":disabled, [aria-disabled=true]");

  // ── the checks ────────────────────────────────────────────────────────────
  function run(opts) {
    const o = opts || {};
    const out = [];
    const add = (rule, el, detail, extra) => out.push(Object.assign({ rule, at: typeof el === "string" ? el : describe(el), detail }, extra || {}));
    const all = [...document.querySelectorAll("body *")];
    const shown = all.filter(visible);

    // duplicate-id: ids must be unique in the whole document.
    const seen = new Map();
    for (const el of document.querySelectorAll("[id]")) {
      if (!el.id) continue;
      seen.set(el.id, (seen.get(el.id) || 0) + 1);
    }
    for (const [id, n] of seen) if (n > 1) add("duplicate-id", "#" + id, `${n} elements share the id`);

    // aria-refs: every id an ARIA attribute names exists.
    for (const el of shown) {
      for (const attr of ["aria-labelledby", "aria-describedby", "aria-controls", "aria-owns", "aria-activedescendant", "for"]) {
        const v = el.getAttribute(attr);
        if (!v || (attr === "for" && el.tagName !== "LABEL")) continue;
        for (const id of v.split(/\s+/)) if (id && !document.getElementById(id)) add("aria-refs", el, `${attr} names #${id}, which does not exist`);
      }
    }

    // role: valid roles and the states they require.
    for (const el of shown) {
      const r = el.getAttribute("role");
      if (r === null) continue;
      const first = r.trim().split(/\s+/)[0];
      if (!VALID_ROLES.has(first)) { add("role", el, `role="${r}" is not an ARIA role`); continue; }
      if ((first === "checkbox" || first === "switch" || first === "radio") && !el.hasAttribute("aria-checked")) add("role", el, `role=${first} without aria-checked`);
      if (first === "gridcell" && !el.closest("[role=row]")) add("role", el, "gridcell outside a row");
      if (first === "row" && !el.closest("[role=grid], [role=treegrid], [role=table], table, [role=rowgroup]")) add("role", el, "row outside a grid or table");
      if (first === "tab" && !el.closest("[role=tablist]")) add("role", el, "tab outside a tablist");
      if (first === "option" && !el.closest("[role=listbox], select, datalist")) add("role", el, "option outside a listbox");
      if (first === "dialog" && !nameOf(el).name) add("name", el, "dialog has no name");
    }
    for (const el of shown) {
      for (const a of ["aria-pressed", "aria-expanded", "aria-selected", "aria-checked"]) {
        const v = el.getAttribute(a);
        if (v !== null && !["true", "false", "mixed", "undefined"].includes(v)) add("role", el, `${a}="${v}" is not a valid value`);
      }
      const ti = el.getAttribute("tabindex");
      if (ti !== null && parseInt(ti, 10) > 0) add("focus-order", el, `tabindex=${ti} reorders the tab sequence`);
    }

    // name: every control, image and landmark that needs a name has one.
    const controls = shown.filter((el) => el.matches(INTERACTIVE) && !hiddenFromAT(el));
    for (const el of controls) {
      if (el.matches("[tabindex]:not(a, button, input, select, textarea, summary, [role])") && !el.matches("[role]")) {
        // A focusable element with no role: a scrolling region needs a name
        // and a role; anything else is a focus stop that says nothing.
        if (!el.getAttribute("aria-label") && !el.getAttribute("aria-labelledby")) add("name", el, "focusable element with no role or name");
        continue;
      }
      const n = nameOf(el);
      if (!n.name) add("name", el, `${roleOf(el) || el.tagName.toLowerCase()} has no accessible name`);
      else if (n.from === "placeholder") add("label", el, `named only by its placeholder ("${n.name.slice(0, 40)}")`);
      else if (n.from === "title" && el.matches("input, select, textarea")) add("label", el, `named only by its title ("${n.name.slice(0, 40)}"), which shows on hover alone`);
    }
    for (const el of shown) {
      if (hiddenFromAT(el)) continue;
      if (el.tagName === "IMG" && !el.hasAttribute("alt")) add("name", el, "img without alt");
      if (el.tagName.toLowerCase() === "svg" && el.getAttribute("role") === "img" && !nameOf(el).name) add("name", el, "svg role=img without a name");
      if (el.tagName.toLowerCase() === "svg" && !el.closest("[aria-hidden=true]") && !el.getAttribute("role") && el.getBoundingClientRect().width > 0) {
        // Decorative SVGs must be hidden, or screen readers may read them as
        // an unnamed image.
        if (!el.closest("button, a, [role=button], [role=img]")) add("name", el, "svg is neither hidden nor named");
      }
      if (el.getAttribute("role") === "img" && !nameOf(el).name) add("name", el, "role=img without a name");
      if (el.matches("[role=meter], [role=progressbar], meter, progress") && !nameOf(el).name) add("name", el, "meter without a name");
    }

    // aria-hidden-focus: nothing hidden from assistive technology can take focus.
    for (const el of document.querySelectorAll("[aria-hidden=true]")) {
      if (!visible(el)) continue;
      for (const f of el.querySelectorAll(INTERACTIVE)) {
        if (visible(f) && f.tabIndex >= 0 && !f.disabled) add("aria-hidden-focus", f, "focusable inside aria-hidden");
      }
    }

    // landmarks: one main, and content inside a landmark.
    const mains = shown.filter((el) => roleOf(el) === "main" && !hiddenFromAT(el));
    const dialogOpen = shown.some((el) => ["dialog", "alertdialog"].includes(roleOf(el)) && el.getAttribute("aria-modal") === "true");
    if (mains.length !== 1 && !dialogOpen) add("landmark", "body", `${mains.length} main landmarks are visible`);
    const LANDMARK = "header, nav, main, footer, aside, form[aria-label], form[aria-labelledby], [role=banner], [role=navigation], [role=main], " +
      "[role=contentinfo], [role=complementary], [role=region], [role=dialog], [role=alertdialog], [role=search], section[aria-label], section[aria-labelledby]";
    for (const el of shown) {
      if (hiddenFromAT(el) || srOnly(el)) continue;
      let direct = false;
      for (const c of el.childNodes) if (c.nodeType === 3 && c.textContent.trim()) { direct = true; break; }
      if (!direct && !el.matches(INTERACTIVE)) continue;
      // A skip link comes before every landmark by design.
      if (el.matches('a[href="#main"]')) continue;
      if (!el.closest(LANDMARK)) add("landmark", el, "content outside every landmark");
    }

    // headings: one h1 per screen, and no level skipped on the way down.
    const heads = shown.filter((el) => !hiddenFromAT(el) && roleOf(el) === "heading")
      .map((el) => ({ el, level: el.getAttribute("aria-level") ? +el.getAttribute("aria-level") : +el.tagName.slice(1) || 2 }));
    const scope = dialogOpen ? heads.filter((h) => h.el.closest("[aria-modal=true]")) : heads.filter((h) => !h.el.closest("[aria-modal=true]"));
    if (!dialogOpen && !scope.some((h) => h.level === 1)) add("heading", "body", "no h1 on the screen");
    for (let i = 1; i < scope.length; i++) {
      if (scope[i].level > scope[i - 1].level + 1) add("heading", scope[i].el, `h${scope[i].level} follows h${scope[i - 1].level}`);
    }
    for (const h of heads) if (!textOf(h.el, 0).trim()) add("heading", h.el, "empty heading");

    // tables: a data table has header cells, and they have text.
    for (const t of shown.filter((el) => el.tagName === "TABLE" && !hiddenFromAT(el))) {
      if (t.getAttribute("role") === "presentation") continue;
      const ths = t.querySelectorAll("th");
      if (!ths.length && t.querySelectorAll("tr").length > 1) add("table", t, "table without header cells");
      for (const th of ths) if (visible(th) && !nameOf(th).name && !textOf(th, 0).trim()) add("table", th, "empty header cell");
    }

    // click-only: something drawn as clickable (a pointer cursor) that the
    // keyboard cannot reach: not a control, not inside one, and with no
    // control inside it that does the same job.
    for (const el of shown) {
      if (hiddenFromAT(el) || el.matches(INTERACTIVE) || el.closest("label, summary, button, a[href], [role=button], [role=option], [role=gridcell], [tabindex]")) continue;
      if (cs(el).cursor !== "pointer") continue;
      if (el.parentElement && cs(el.parentElement).cursor === "pointer" && !el.parentElement.matches(INTERACTIVE)) continue;
      if (el.querySelector(INTERACTIVE)) continue;
      add("click-only", el, "looks clickable but cannot be reached or used from the keyboard");
    }

    // hover-only: a title that says something the element does not, which a
    // touch or keyboard user never sees.
    for (const el of shown) {
      const title = el.getAttribute("title");
      if (!title || hiddenFromAT(el)) continue;
      const said = (textOf(el, 0) + " " + (el.getAttribute("aria-label") || "")).replace(/\s+/g, " ").trim().toLowerCase();
      const norm = title.replace(/\s+/g, " ").trim().toLowerCase();
      if (said && (said.includes(norm) || norm.includes(said) && norm.length - said.length < 4)) continue;
      add("hover-only", el, `title "${title.slice(0, 60)}" says what the element does not`);
    }

    // contrast: every visible run of text, measured from computed colors.
    if (o.contrast !== false) {
      for (const el of shown) {
        if (srOnly(el) || disabled(el)) continue;
        let text = "";
        for (const c of el.childNodes) if (c.nodeType === 3) text += c.textContent;
        const isField = el.matches("input:not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]):not([type=file]), textarea, select");
        if (!text.trim() && !isField) continue;
        const s = cs(el);
        if (s.visibility !== "visible") continue;
        const fg = parse(s.color);
        const bg = bgUnder(el, true);
        if (bg.complex) continue;
        const op = opacityChain(el);
        const fgc = over([fg[0], fg[1], fg[2], fg[3] * op], bg.rgb);
        const px = parseFloat(s.fontSize), wt = parseInt(s.fontWeight, 10);
        const need = isLarge(px, wt) ? 3 : 4.5;
        const r = ratio(fgc, bg.rgb);
        if (r + 0.005 < need && (text.trim() || (isField && el.value))) {
          add("contrast", el, `${r.toFixed(2)}:1 for ${px}px/${wt} text "${(text.trim() || el.value || "").slice(0, 30)}"; needs ${need}:1`,
            { fg: fgc.map(Math.round), bg: bg.rgb });
        }
        if (isField && el.placeholder && !el.value) {
          const ph = parse(cs(el, "::placeholder").color);
          const pc = over([ph[0], ph[1], ph[2], ph[3] * op], bg.rgb);
          const pr = ratio(pc, bg.rgb);
          if (pr + 0.005 < 4.5) add("contrast", el, `placeholder ${pr.toFixed(2)}:1; needs 4.5:1`);
        }
      }

      // Non-text: the edge of a text field against what surrounds it.
      for (const el of shown.filter((e) => e.matches("input:not([type=checkbox]):not([type=radio]):not([type=hidden]):not([type=range]):not([type=file]), textarea, select") && !disabled(e))) {
        if (srOnly(el)) continue;
        const s = cs(el);
        const around = bgUnder(el, false).rgb;
        const inside = over(parse(s.backgroundColor), around);
        const bw = parseFloat(s.borderBottomWidth) || 0;
        const border = bw > 0 && s.borderBottomStyle !== "none" ? over(parse(s.borderBottomColor), around) : null;
        const best = Math.max(border ? ratio(border, around) : 0, border ? ratio(border, inside) : 0, ratio(inside, around));
        if (best + 0.005 < 3) add("contrast-ui", el, `field edge ${best.toFixed(2)}:1 against its surroundings; needs 3:1`);
      }
    }

    // overflow: nothing pushes the page sideways. A table may scroll inside
    // its own box; that is not page overflow.
    const vw = document.documentElement.clientWidth;
    if (document.documentElement.scrollWidth > vw + 1) {
      const culprits = [];
      for (const el of shown) {
        const r = el.getBoundingClientRect();
        if (r.right <= vw + 1 || r.width === 0) continue;
        let clipped = false;
        for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
          const ps = cs(p);
          if (/(auto|scroll|hidden|clip)/.test(ps.overflowX) && p.getBoundingClientRect().right <= vw + 1) { clipped = true; break; }
        }
        if (clipped) continue;
        const parentOver = el.parentElement && el.parentElement.getBoundingClientRect().right > vw + 1;
        if (!parentOver || el.parentElement === document.body) culprits.push(el);
      }
      add("overflow", culprits.length ? culprits[0] : "html",
        `page is ${document.documentElement.scrollWidth}px wide in a ${vw}px viewport` +
        (culprits.length ? `; widest: ${culprits.slice(0, 3).map(describe).join(", ")}` : ""));
    }

    // text-overlap: two runs of text drawn over each other, which large text
    // or compact density can cause. Only elements that hold text of their
    // own are compared, and never an element with its own ancestor.
    {
      const boxes = [];
      for (const el of shown) {
        if (srOnly(el) || hiddenFromAT(el) && !el.closest(".bed-labels")) continue;
        let txt = "";
        for (const c of el.childNodes) if (c.nodeType === 3) txt += c.textContent;
        if (!txt.trim()) continue;
        // Text cut off by an ancestor (an ellipsis, a clipped cell) is
        // measured only where it is drawn.
        let clip = { left: -1e9, top: -1e9, right: 1e9, bottom: 1e9 };
        for (let n = el; n && n !== document.body; n = n.parentElement) {
          const s = cs(n);
          if (s.overflowX !== "visible" || s.overflowY !== "visible") {
            const b = n.getBoundingClientRect();
            clip = { left: Math.max(clip.left, b.left), top: Math.max(clip.top, b.top), right: Math.min(clip.right, b.right), bottom: Math.min(clip.bottom, b.bottom) };
          }
        }
        for (const c of el.childNodes) {
          if (c.nodeType !== 3 || !c.textContent.trim()) continue;
          const rng = document.createRange();
          rng.selectNodeContents(c);
          for (const q of rng.getClientRects()) {
            const r = { left: Math.max(q.left, clip.left), top: Math.max(q.top, clip.top), right: Math.min(q.right, clip.right), bottom: Math.min(q.bottom, clip.bottom) };
            if (r.right - r.left > 2 && r.bottom - r.top > 2) boxes.push({ el, r });
          }
        }
      }
      const seenPair = new Set();
      for (let i = 0; i < boxes.length; i++) {
        for (let j = i + 1; j < boxes.length; j++) {
          const a = boxes[i], b = boxes[j];
          if (a.el === b.el || a.el.contains(b.el) || b.el.contains(a.el)) continue;
          const w = Math.min(a.r.right, b.r.right) - Math.max(a.r.left, b.r.left);
          const h = Math.min(a.r.bottom, b.r.bottom) - Math.max(a.r.top, b.r.top);
          if (w <= 3 || h <= 3) continue;
          // Something deliberately layered (a fixed bar, a dialog, a sticky
          // label) sits over scrolled content; only same-layer text counts.
          const layer = (el) => { for (let n = el; n; n = n.parentElement) { const p = cs(n).position; if (p === "fixed" || p === "sticky" || p === "absolute") return n; } return null; };
          if (layer(a.el) !== layer(b.el)) continue;
          const key = describe(a.el) + "|" + describe(b.el);
          if (seenPair.has(key)) continue;
          seenPair.add(key);
          add("text-overlap", a.el, `text overlaps ${describe(b.el)} by ${Math.round(w)}x${Math.round(h)}px`);
        }
      }
    }

    // target-size: touch targets at phone width. 44 px is the brief's bar
    // (WCAG 2.5.5); 24 px is the AA floor (2.5.8). A link inside a sentence
    // is exempt, as WCAG exempts it.
    if (o.targets) {
      for (const el of controls) {
        if (srOnly(el)) continue;
        if (el.matches("input[type=checkbox], input[type=radio]") && el.closest("label")) {
          const lab = el.closest("label").getBoundingClientRect();
          if (lab.height >= o.targets && lab.width >= o.targets) continue;
        }
        if (el.matches("input[type=checkbox], input[type=radio]") && el.labels && [...el.labels].some((l) => { const r = l.getBoundingClientRect(); return r.height >= o.targets; })) continue;
        const r = el.getBoundingClientRect();
        if (r.width === 0) continue;
        const s = cs(el);
        // WCAG's inline exception: a link, or a button drawn as one, inside a
        // sentence or a run of text.
        if ((el.tagName === "A" || el.tagName === "BUTTON") && /^inline/.test(s.display) && !el.classList.contains("button")) {
          const p = el.parentElement;
          let own = "";
          if (p) for (const c of p.childNodes) if (c.nodeType === 3) own += c.textContent;
          if (own.replace(/[\s,.;:]+/g, "").length > 0) continue;
        }
        // The topology map scales itself to fit the screen, and its nodes with
        // it; zooming in enlarges them, and every device on it is also in
        // All devices at full size.
        if (el.closest("foreignObject")) continue;
        if (el.matches(".tile, [role=gridcell]")) {
          // Tiles are a map, held at 24 px so a row stays sixteen addresses
          // (design §3, as built in U2). The list view is the full-size
          // alternative. Checked against the AA floor instead.
          if (r.width + 0.5 < 24 || r.height + 0.5 < 24) add("target-size", el, `tile ${Math.round(r.width)}x${Math.round(r.height)}px; below 24px`);
          // A stretched tile turns stone's dot into an oval and breaks the row.
          else if (el.matches(".tile") && Math.abs(r.width - r.height) > 0.5) add("target-size", el, `tile ${Math.round(r.width)}x${Math.round(r.height)}px; not square`);
          continue;
        }
        if (r.height + 0.5 < o.targets || r.width + 0.5 < o.targets) {
          add("target-size", el, `${Math.round(r.width)}x${Math.round(r.height)}px; needs ${o.targets}px`);
        }
      }
    }

    // motion: with reduced motion set, nothing animates or transitions.
    if (o.reducedMotion) {
      for (const el of shown) {
        const s = cs(el);
        const dur = (v) => Math.max(...v.split(",").map((x) => parseFloat(x) * (x.trim().endsWith("ms") ? 1 : 1000)));
        if (s.animationName !== "none" && dur(s.animationDuration) > 1) add("motion", el, `animation ${s.animationName} runs ${s.animationDuration} with reduced motion`);
        if (s.transitionProperty !== "none" && dur(s.transitionDuration) > 1) add("motion", el, `transition ${s.transitionDuration} with reduced motion`);
      }
      if (cs(document.documentElement).scrollBehavior === "smooth") add("motion", "html", "smooth scrolling with reduced motion");
    }

    return out;
  }

  // focusRing measures the indicator on the focused element: an outline at
  // least 2 px wide at 3:1 against what it is drawn over.
  function focusRing() {
    const el = document.activeElement;
    if (!el || el === document.body) return { ok: false, at: "body", why: "focus is on the page body" };
    const s = cs(el);
    const r = el.getBoundingClientRect();
    const at = describe(el);
    if (!visible(el) || r.width === 0 || r.height === 0) return { ok: false, at, why: "focused element is not visible" };
    const name = nameOf(el).name;
    if (r.bottom < 0 || r.top > window.innerHeight) return { ok: false, at, why: "focused element is off screen" };
    // Obscured: something else sits over the center of the focused element.
    const cx = Math.min(Math.max(r.left + r.width / 2, 0), window.innerWidth - 1), cy = Math.min(Math.max(r.top + r.height / 2, 0), window.innerHeight - 1);
    const top = document.elementFromPoint(cx, cy);
    const obscured = top && !(el.contains(top) || top.contains(el) || (top.closest && top.closest("label") && top.closest("label").contains(el)));
    const w = parseFloat(s.outlineWidth) || 0;
    if (s.outlineStyle === "none" || w < 2) {
      return { ok: false, at, name, why: `no focus outline (outline ${s.outlineStyle} ${s.outlineWidth}, box-shadow ${s.boxShadow.slice(0, 40)})`, obscured };
    }
    const behind = parseFloat(s.outlineOffset) < 0 ? bgUnder(el, true) : bgUnder(el, false);
    const ring = over(parse(s.outlineColor), behind.rgb);
    const cr = ratio(ring, behind.rgb);
    return { ok: cr + 0.005 >= 3, at, name, why: cr + 0.005 >= 3 ? "" : `focus outline ${cr.toFixed(2)}:1 against ${behind.rgb}; needs 3:1`, ratio: +cr.toFixed(2), obscured };
  }

  root.TesseraAudit = { luminance, ratio, over, simulate, deltaE, lab, isLarge, CVD, run, focusRing, nameOf, describe, parse, bgUnder };
})(typeof window !== "undefined" ? window : globalThis);
