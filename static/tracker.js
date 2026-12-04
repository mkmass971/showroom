(function () {
  "use strict";

  var SENT = {};

  function payloadFor(el) {
    var item = el.getAttribute("data-track-item");
    var category = el.getAttribute("data-track-category");
    if (!item && el.tagName === "A") {
      var href = el.getAttribute("href") || "";
      if (!href || href.charAt(0) === "#") { return null; }
      item = el.textContent.replace(/\s+/g, " ").trim().slice(0, 80) || href;
      category = "link";
    }
    if (!item) { return null; }
    return {
      action_type: el.getAttribute("data-track-action") || "view",
      item_name: item,
      category: category || "",
      url_visited: el.tagName === "A" ? el.getAttribute("href") : window.location.pathname
    };
  }

  function send(payload) {
    if (!payload || !window.navigator || !navigator.sendBeacon) { return; }
    var body = JSON.stringify(payload);
    if (SENT[body]) { return; }
    SENT[body] = true;
    try {
      navigator.sendBeacon("/track_view", new Blob([body], { type: "application/json" }));
    } catch (e) {
      SENT[body] = false;
    }
  }

  document.addEventListener("click", function (e) {
    var el = e.target && e.target.closest ? e.target.closest("[data-track-item], a") : null;
    if (!el) { return; }
    if (el.closest(".navbar") || el.closest(".site-footer")) { return; }
    send(payloadFor(el));
  }, true);

  document.addEventListener("DOMContentLoaded", function () {
    var main = document.querySelector(".model-card");
    if (main && main.getAttribute("data-track-item")) {
      send(payloadFor(main));
    }
  });
})();