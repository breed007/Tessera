"use strict";

// The component sheet (#design): every token, tile state and component of the
// 2.0 design system, drawn twice, in the light and the dark theme side by side,
// so a change can be checked in both at once. It shows synthetic data only:
// documentation addresses (RFC 5737) and documentation MACs (RFC 7042).
(function () {
  var I = function (n, l) { return window.TesseraIcons.svg(n, l); };

  var FAMILIES = [
    ["infra", "Network infrastructure", "Lapis"],
    ["compute", "Servers and storage", "Verdigris"],
    ["personal", "Computers and phones", "Ochre"],
    ["media", "Media and displays", "Porphyry"],
    ["things", "IoT and VoIP", "Olive"],
    ["periph", "Printers and cameras", "Umber"],
    ["unknown", "Not yet identified", "Stone"],
  ];

  // A tile with no label sits beside the words that name it, so it is hidden
  // from screen readers rather than read as an unnamed image.
  function tile(cls, label) {
    if (!label) return '<span class="tile ' + cls + '" aria-hidden="true"></span>';
    return '<span class="tile ' + cls + '" role="img" aria-label="' + label + '"></span>';
  }
  function figure(cls, caption) {
    return '<figure><span class="mosaic">' + tile(cls, caption) + "</span><figcaption>" + caption + "</figcaption></figure>";
  }

  function swatches() {
    var ground = [["--mortar", "Mortar"], ["--bed", "Bed"], ["--raised", "Raised"], ["--ink", "Ink"], ["--ink-2", "Ink 2"], ["--ink-3", "Ink 3 (marks only)"], ["--rule", "Rule"]];
    var glaze = FAMILIES.map(function (f) { return ["--t-" + f[0], f[2]]; });
    glaze.push(["--risk", "Cinnabar"]);
    var cell = function (s) { return '<div><i style="--sw:var(' + s[0] + ')"></i><span>' + s[1] + "<br><code>" + s[0] + "</code></span></div>"; };
    return '<div class="sheet-swatches">' + ground.concat(glaze).map(cell).join("") + "</div>";
  }

  function states() {
    var out = FAMILIES.map(function (f) { return figure("f-" + f[0], f[1]); });
    out.push(figure("f-compute stale", "Not seen lately"));
    out.push(figure("f-infra reserved", "Reserved, empty"));
    out.push(figure("free", "Free"));
    out.push(figure("f-things excluded", "Kept out of probing"));
    out.push(figure("free excluded", "Free, kept out of probing"));
    out.push(figure("f-decoy decoy excluded", "Decoy"));
    out.push(figure("f-infra conflict", "Sources disagree about what it is"));
    out.push(figure("f-personal new", "New"));
    out.push(figure("f-compute selected", "Selected"));
    return '<div class="sheet-states">' + out.join("") + "</div>";
  }

  // A 16-wide strip of a /27: mixed families and states, as the floor shows it.
  function strip() {
    var row = ["f-infra", "free", "f-compute", "f-compute stale", "f-personal new", "free", "f-media",
      "f-things excluded", "f-periph", "free", "f-infra conflict", "f-unknown", "free", "f-infra reserved", "f-personal", "free",
      "f-things", "f-things", "free", "free", "f-compute selected", "free", "f-media stale", "free",
      "free", "f-unknown", "free", "free", "f-personal", "free", "free", "free"];
    var tiles = row.map(function (c, i) {
      return '<button type="button" class="tile ' + c + '" aria-label="198.51.100.' + i + '"' +
        (c.indexOf("free") === 0 ? ' tabindex="-1"' : "") + (c.indexOf("selected") !== -1 ? ' aria-pressed="true"' : "") + "></button>";
    }).join("");
    return '<div style="overflow-x:auto"><div class="mosaic" role="group" aria-label="198.51.100.0/27">' + tiles + "</div></div>";
  }

  function legend() {
    return '<ul class="legend">' + FAMILIES.map(function (f) {
      return '<li><span class="mosaic" style="--cols:1;padding:1px">' + tile("f-" + f[0], "") + "</span>" + f[1] + "</li>";
    }).join("") + "</ul>";
  }

  function type() {
    return '<div class="sheet-type">' +
      '<p style="font-size:var(--fs-display);font-weight:var(--w-display);letter-spacing:-0.02em;line-height:1.2">IoT network</p>' +
      '<p style="font-size:var(--fs-title);font-weight:var(--w-display);line-height:1.25">Robot vacuum</p>' +
      '<p style="font-size:var(--fs-heading);font-weight:var(--w-strong)">Why Tessera thinks so</p>' +
      "<p>Body text at 15 px, 1.5 line height. Addresses and MACs use tabular figures: 198.51.100.34, 00:00:5e:00:53:12.</p>" +
      '<p style="font-size:var(--fs-small);color:var(--ink-2)">Small text at 13 px for notes and captions.</p>' +
      '<p style="font-size:var(--fs-heading)">0O 1lI 5S 8B</p>' +
      "<p><code>--w-body</code>, <b>--w-strong</b>, " +
      '<span style="font-weight:var(--w-display)">--w-display</span></p></div>';
  }

  function buttons() {
    return '<div class="sheet-row">' +
      '<button type="button" class="button primary">' + I("correct") + "Correct a claim</button>" +
      '<button type="button" class="button">' + I("rename") + "Rename</button>" +
      '<button type="button" class="button">' + I("keep-out") + "Keep out</button>" +
      '<button type="button" class="button quiet">Show history</button>' +
      '<button type="button" class="button danger">Forget device</button>' +
      '<button type="button" class="button" disabled>Rescan</button></div>' +
      '<div class="sheet-row" style="margin-top:12px">' +
      '<div class="segmented" role="group" aria-label="View"><button type="button" aria-pressed="true">Mosaic</button><button type="button" aria-pressed="false">List</button><button type="button" aria-pressed="false">Changes</button></div></div>';
  }

  function forms(id) {
    return '<div class="control"><label for="ds-name-' + id + '">Name</label>' +
      '<input class="input" id="ds-name-' + id + '" value="Robot vacuum"></div>' +
      '<div class="control"><label for="ds-addr-' + id + '">Address</label>' +
      '<input class="input" id="ds-addr-' + id + '" value="198.51.100.300" aria-invalid="true" aria-describedby="ds-addr-err-' + id + '">' +
      '<p class="error" id="ds-addr-err-' + id + '">That is not an IPv4 address. Use four numbers from 0 to 255, such as 198.51.100.34.</p></div>' +
      '<div class="control"><label for="ds-find-' + id + '">Find</label>' +
      '<input class="input" type="search" id="ds-find-' + id + '" placeholder="Find a device, address, MAC or vendor"></div>' +
      '<div class="control"><label for="ds-kind-' + id + '">Kind</label>' +
      '<select class="select" id="ds-kind-' + id + '"><option>NAS</option><option>Router</option><option>Camera</option></select></div>' +
      '<label class="check"><input type="checkbox" checked> Expected on this network</label>';
  }

  function claims() {
    return '<div class="finding"><b>Two sources disagree about the model.</b>The controller says DS920+; the device announces DS923+ over mDNS.</div>' +
      '<table class="claims"><tbody>' +
      '<tr><th scope="row">Kind</th><td><span class="val">NAS <span class="meter" role="img" aria-label="Confidence 90 percent"><b style="width:90%"></b></span></span>' +
      '<span class="why">The device announced its own model over mDNS.</span></td></tr>' +
      '<tr><th scope="row">Model</th><td><span class="val">DS920+</span><span class="why">Self-reported, confirmed by the controller.</span></td></tr>' +
      '<tr><th scope="row">Identity</th><td><span class="val">00:00:5e:00:53:12</span><span class="why">Hardware address from the controller and ARP; same device since August.</span></td></tr>' +
      '<tr><th scope="row">Address</th><td><span class="val">198.51.100.34</span><span class="why">From DHCP, reserved on the controller.</span></td></tr>' +
      "</tbody></table>";
  }

  function timeline() {
    return '<ol class="timeline">' +
      '<li><time datetime="2026-12-08">Dec 8</time><span>Reclassified from <b>unknown</b> to <b>NAS</b> after an mDNS answer.</span></li>' +
      '<li><time datetime="2026-11-30">Nov 30</time><span>Address changed from 198.51.100.33 to 198.51.100.34.</span></li>' +
      '<li><time datetime="2026-08-14">Aug 14</time><span>First seen by the controller as 00:00:5e:00:53:12.</span></li></ol>';
  }

  function glyphs() {
    return '<div class="sheet-glyphs">' + window.TesseraIcons.names.map(function (n) {
      return "<span>" + I(n) + n + "</span>";
    }).join("") + "</div>";
  }

  function section(title, note, body) {
    return '<section class="sheet-section"><h3>' + title + "</h3>" + (note ? "<p>" + note + "</p>" : "") + body + "</section>";
  }

  function theme(name, label) {
    return '<div class="sheet-theme" data-theme="' + name + '"><h2>' + label + "</h2>" +
      section("Color", "Glazes are device families. Cinnabar marks conflicts and findings and nothing else.", swatches()) +
      section("Type", "Atkinson Hyperlegible Next, one family, weights stepped down in dark mode.", type()) +
      section("Tile states", "Every tile has a fired edge that meets 3:1 against the mortar.", states()) +
      section("A floor", "198.51.100.0/27, one tile per address, left to right.", strip() + '<div style="margin-top:12px">' + legend() + "</div>") +
      section("Buttons", "", buttons()) +
      section("Form controls", "", forms(name)) +
      section("Claims", "", claims()) +
      section("Timeline", "", timeline()) +
      section("Icons", "", glyphs()) +
      "</div>";
  }

  function choice(field, options, current) {
    return '<div class="segmented" role="group" aria-label="' + field.label + '">' + options.map(function (o) {
      return '<button type="button" data-pref="' + field.key + '" data-value="' + o[0] + '" aria-pressed="' + (current === o[0]) + '">' + o[1] + "</button>";
    }).join("") + "</div>";
  }

  // render draws the sheet into el. onChoose is called with the full
  // preferences after a text size or density change, so the caller can save
  // them on the account the same way the appearance switch does.
  function render(el, onChoose) {
    var A = window.TesseraAppearance;
    var p = A.get();
    el.innerHTML = '<section class="panel"><div class="sheet-intro"><h1>Component sheet</h1>' +
      "<p>The 2.0 design system in both themes. Synthetic data only. The controls below change your own preferences.</p></div>" +
      '<div class="sheet-row" style="margin-bottom:18px">' +
      '<div id="ds-appearance"></div>' +
      choice({ key: "text_size", label: "Text size" }, [["default", "Default text"], ["large", "Large text"]], p.text_size) +
      choice({ key: "density", label: "Density" }, [["comfortable", "Comfortable"], ["compact", "Compact"]], p.density) +
      "</div>" +
      '<div class="sheet-themes">' + theme("light", "Light") + theme("dark", "Dark") + "</div></section>";
    A.renderSwitch(document.getElementById("ds-appearance"), onChoose);
    var prefButtons = el.querySelectorAll("[data-pref]");
    for (var i = 0; i < prefButtons.length; i++) {
      prefButtons[i].addEventListener("click", function (e) {
        var b = e.currentTarget, patch = {};
        patch[b.getAttribute("data-pref")] = b.getAttribute("data-value");
        var now = A.apply(patch);
        var group = b.parentNode.querySelectorAll("button");
        for (var j = 0; j < group.length; j++) group[j].setAttribute("aria-pressed", String(group[j] === b));
        if (onChoose) onChoose(now);
      });
    }
  }

  window.TesseraDesign = { render: render };
})();
