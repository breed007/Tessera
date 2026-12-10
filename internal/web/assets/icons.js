"use strict";

// Tessera's interface icons, drawn for this project on a 24-unit grid with a
// 1.75 stroke, round caps and joins, in currentColor so they take the text
// color of whatever they sit in and follow the theme. Inline SVG, so the CSP
// needs nothing new and the set ships inside the binary like everything else.
//
// Keep the set small: an icon earns a place when a 2.0 screen needs it. Device
// families match the seven glazes in docs/design-2.0.md §3.
(function () {
  var P = {
    // Find and navigate
    search: '<circle cx="10.5" cy="10.5" r="6"/><path d="M15 15l5 5"/>',
    network: '<rect x="9" y="3" width="6" height="5" rx="1"/><rect x="3" y="16" width="6" height="5" rx="1"/><rect x="15" y="16" width="6" height="5" rx="1"/><path d="M12 8v4M6 16v-4h12v4"/>',
    chevron: '<path d="M9 6l6 6-6 6"/>',
    close: '<path d="M6 6l12 12M18 6L6 18"/>',

    // Device families
    infra: '<rect x="3" y="12" width="18" height="7" rx="2"/><path d="M7 12V6M17 12V6M7 15.5h.01M10.5 15.5h.01"/>',
    compute: '<rect x="4" y="4" width="16" height="7" rx="1.5"/><rect x="4" y="13" width="16" height="7" rx="1.5"/><path d="M8 7.5h.01M8 16.5h.01M12 7.5h4M12 16.5h4"/>',
    personal: '<rect x="5" y="5" width="14" height="10" rx="1.5"/><path d="M3 19h18"/>',
    media: '<rect x="3" y="4" width="18" height="12" rx="1.5"/><path d="M12 16v4M8.5 20h7"/>',
    things: '<path d="M9 18h6M10 21h4M12 3a6 6 0 0 0-4 10.5c.7.7 1 1.5 1 2.5h6c0-1 .3-1.8 1-2.5A6 6 0 0 0 12 3z"/>',
    periph: '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="1.5"/><rect x="7" y="14" width="10" height="7" rx="1"/>',
    unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17h.01"/>',

    // Tile states
    active: '<rect x="5" y="5" width="14" height="14" rx="2" fill="currentColor"/>',
    stale: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
    reserved: '<rect x="5" y="5" width="14" height="14" rx="2"/>',
    free: '<rect x="5" y="5" width="14" height="14" rx="2" stroke-dasharray="2 3"/><circle cx="12" cy="12" r="1.25" fill="currentColor" stroke="none"/>',
    excluded: '<circle cx="12" cy="12" r="9"/><path d="M5.6 5.6l12.8 12.8"/>',
    conflict: '<path d="M12 4l9 15H3z"/><path d="M12 10v4M12 17h.01"/>',
    "new": '<path d="M12 3v4M12 17v4M3 12h4M17 12h4M6 6l2.5 2.5M15.5 15.5L18 18M6 18l2.5-2.5M15.5 8.5L18 6"/>',

    // Actions
    correct: '<path d="M4 20h4L19 9l-4-4L4 16z"/><path d="M13 7l4 4"/>',
    rename: '<path d="M3 12V4h8l10 10-8 8z"/><circle cx="7.5" cy="7.5" r="1"/>',
    "keep-out": '<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/><path d="M9 9l6 6"/>',
    rescan: '<path d="M20 12a8 8 0 1 1-2.3-5.6"/><path d="M20 4v5h-5"/>',
    "export": '<path d="M12 4v11M7 10l5 5 5-5M5 20h14"/>',
    check: '<path d="M5 12.5l4.5 4.5L19 7"/>',
  };

  function esc(s) {
    return String(s).replace(/[&<>"]/g, function (c) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]; });
  }

  // svg returns the icon's markup. With a label it is announced as an image of
  // that name; without one it is decorative and hidden from screen readers, so
  // the visible text next to it carries the meaning.
  function svg(name, label) {
    var body = P[name];
    if (!body) return "";
    var a11y = label ? ' role="img" aria-label="' + esc(label) + '"' : ' aria-hidden="true"';
    return '<svg class="glyph" viewBox="0 0 24 24" focusable="false"' + a11y + ">" + body + "</svg>";
  }

  window.TesseraIcons = { svg: svg, names: Object.keys(P) };
})();
