// Tessera UI: where keyboard focus goes when an overlay closes. No DOM
// lookups of its own, so internal/web/jstest can run it under Node.
(function (root) {
  "use strict";

  // remember records what had focus when an overlay opened: the element and
  // its id, so a refresh that redraws it can still be found by id.
  function remember(active, body) {
    return active && active !== body ? { el: active, id: active.id || "" } : null;
  }

  // usable reports whether an element can take focus back: still in the
  // document and rendered.
  function usable(el) {
    return !!el && el.isConnected !== false && el.offsetParent !== null;
  }

  // restore puts focus back on what opened an overlay, found again by id if
  // it was redrawn. If that is gone or hidden, focus goes to the fallback
  // (the close button of a dialog still open underneath), so the keyboard is
  // never left on the page body. Returns the element focused, or null.
  function restore(saved, byId, fallback) {
    let back = null;
    if (saved) back = saved.el && saved.el.isConnected !== false ? saved.el : saved.id ? byId(saved.id) : null;
    const target = usable(back) ? back : usable(fallback) ? fallback : null;
    if (target) target.focus();
    return target;
  }

  root.TesseraFocus = { remember, restore, usable };
})(typeof window !== "undefined" ? window : globalThis);
