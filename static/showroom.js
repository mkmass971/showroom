(function () {
  "use strict";

  var MAX_COMPARE = 3;
  var selected = [];

  function num(text) {
    if (!text) { return 0; }
    var m = String(text).replace(/,/g, "").match(/\d+(\.\d+)?/);
    return m ? parseFloat(m[0]) : 0;
  }

  function debounce(fn, wait) {
    var t = null;
    return function () {
      clearTimeout(t);
      t = setTimeout(fn, wait);
    };
  }

  /* ---------- scroll to top ---------- */
  var top = document.getElementById("scrollTop");
  if (top) {
    window.addEventListener("scroll", function () {
      top.classList.toggle("show", window.scrollY > 400);
    }, { passive: true });
  }

  /* ---------- live search / filter / sort ---------- */
  var grid = document.getElementById("showroomGrid");
  if (grid) {
    var cards = Array.prototype.slice.call(grid.querySelectorAll(".model-card"));
    var search = document.getElementById("filterSearch");
    var kindSel = document.getElementById("filterKind");
    var sortSel = document.getElementById("filterSort");
    var counter = document.getElementById("resultCount");

    function apply() {
      var q = (search && search.value ? search.value : "").toLowerCase().trim();
      var kind = kindSel ? kindSel.value : "";
      var sort = sortSel ? sortSel.value : "featured";
      var shown = [];

      for (var i = 0; i < cards.length; i++) {
        var card = cards[i];
        var name = (card.getAttribute("data-name") || "").toLowerCase();
        var brand = (card.getAttribute("data-brand") || "").toLowerCase();
        var k = card.getAttribute("data-kind") || "";
        var ok = true;
        if (q && name.indexOf(q) === -1 && brand.indexOf(q) === -1) { ok = false; }
        if (kind && k !== kind) { ok = false; }
        card.style.display = ok ? "" : "none";
        if (ok) { shown.push(card); }
      }

      if (sort === "hp" || sort === "speed" || sort === "price") {
        shown.sort(function (a, b) {
          var key = sort === "hp" ? "data-power" : (sort === "speed" ? "data-speed" : "data-price");
          var av = num(a.getAttribute(key));
          var bv = num(b.getAttribute(key));
          return sort === "price" ? av - bv : bv - av;
        });
        var parent = shown[0] ? shown[0].parentNode : null;
        if (parent) {
          for (var j = 0; j < shown.length; j++) {
            parent.appendChild(shown[j]);
          }
        }
      }

      if (counter) { counter.textContent = shown.length; }
    }

    if (search) { search.addEventListener("input", debounce(apply, 150)); }
    if (kindSel) { kindSel.addEventListener("change", apply); }
    if (sortSel) { sortSel.addEventListener("change", apply); }
    apply();
  }

  /* ---------- compare drawer ---------- */
  function renderCompare() {
    var bar = document.getElementById("compareBar");
    if (!bar) { return; }
    var inner = bar.querySelector(".cb-inner");
    var head = bar.querySelector(".cb-head");

    if (!selected.length) {
      bar.classList.remove("is-open");
      return;
    }
    bar.classList.add("is-open");

    if (head) {
      head.innerHTML = '<span class="text-muted small fw-bold">' + selected.length +
        ' / ' + MAX_COMPARE + ' selected</span>';
    }

    var rows = [
      ["Price", "price", true],
      ["Power", "power", false],
      ["0-100 km/h", "accel", true],
      ["Top Speed", "speed", false]
    ];

    var html = '<table class="table table-sm mb-0 align-middle"><thead><tr><th class="text-muted small">Spec</th>';
    for (var i = 0; i < selected.length; i++) {
      html += '<th class="text-white small">' + selected[i].name + "</th>";
    }
    html += "</tr></thead><tbody>";

    for (var r = 0; r < rows.length; r++) {
      var key = rows[r][1];
      var lowerWins = rows[r][2];
      var best = null;
      for (var s = 0; s < selected.length; s++) {
        var v = selected[s][key];
        if (best === null || (lowerWins ? v < best : v > best)) { best = v; }
      }
      html += '<tr><td class="text-muted small">' + rows[r][0] + "</td>";
      for (var c = 0; c < selected.length; c++) {
        var val = selected[c][key];
        var cls = val === best ? ' class="win"' : "";
        var text = key === "price" ? "₹" + val.toLocaleString("en-IN") : (val || "—");
        html += "<td" + cls + ">" + text + "</td>";
      }
      html += "</tr>";
    }
    html += "</tbody></table>";
    inner.innerHTML = html;
  }

  window.addToCompare = function (card) {
    if (!card) { return; }
    var name = card.getAttribute("data-name");
    if (!name) { return; }
    for (var i = 0; i < selected.length; i++) {
      if (selected[i].name === name) { return; }
    }
    if (selected.length >= MAX_COMPARE) { selected.shift(); }
    selected.push({
      name: name,
      power: num(card.getAttribute("data-power")),
      speed: num(card.getAttribute("data-speed")),
      accel: num(card.getAttribute("data-accel")),
      price: num(card.getAttribute("data-price"))
    });
    renderCompare();
  };

  window.clearCompare = function () {
    selected = [];
    renderCompare();
  };
})();