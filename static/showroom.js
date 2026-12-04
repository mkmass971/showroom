(function () {
  "use strict";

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
      var q = (search && search.value || "").toLowerCase().trim();
      var kind = kindSel ? kindSel.value : "";
      var sort = sortSel ? sortSel.value : "featured";

      var visible = cards.filter(function (card) {
        var name = (card.getAttribute("data-name") || "").toLowerCase();
        var brand = (card.getAttribute("data-brand") || "").toLowerCase();
        var k = card.getAttribute("data-kind") || "";
        if (q && name.indexOf(q) === -1 && brand.indexOf(q) === -1) { return false; }
        if (kind && k !== kind) { return false; }
        return true;
      });

      if (sort === "hp") {
        visible.sort(function (a, b) {
          return num(b.getAttribute("data-power")) - num(a.getAttribute("data-power"));
        });
      } else if (sort === "speed") {
        visible.sort(function (a, b) {
          return num(b.getAttribute("data-speed")) - num(a.getAttribute("data-speed"));
        });
      } else if (sort === "price") {
        visible.sort(function (a, b) {
          return num(a.getAttribute("data-price")) - num(b.getAttribute("data-price"));
        });
      }

      cards.forEach(function (c) { c.style.display = "none"; });
      visible.forEach(function (c) { c.style.display = ""; });

      if (counter) { counter.textContent = visible.length; }
    }

    if (search) { search.addEventListener("input", debounce(apply, 120)); }
    if (kindSel) { kindSel.addEventListener("change", apply); }
    if (sortSel) { sortSel.addEventListener("change", apply); }
    apply();
  }

  /* ---------- spec modal ---------- */
  var modalEl = document.getElementById("specModal");
  if (modalEl && window.bootstrap) {
    var modal = new bootstrap.Modal(modalEl);
    document.addEventListener("click", function (e) {
      var trigger = e.target.closest ? e.target.closest("[data-spec-name]") : null;
      if (!trigger) { return; }
      e.preventDefault();

      var name = trigger.getAttribute("data-spec-name");
      var brand = trigger.getAttribute("data-brand") || "";
      var img = trigger.getAttribute("data-spec-image") || "";
      var power = num(trigger.getAttribute("data-power"));
      var speed = num(trigger.getAttribute("data-speed"));
      var accel = num(trigger.getAttribute("data-accel"));
      var desc = trigger.getAttribute("data-desc") || "";

      modalEl.querySelector(".spec-name").textContent = name;
      modalEl.querySelector(".spec-brand").textContent = brand;
      modalEl.querySelector(".spec-desc").textContent = desc;
      var im = modalEl.querySelector(".spec-img");
      im.src = img;
      im.onerror = function () {
        this.onerror = null;
        this.src = "/static/images/placeholders/car-default.svg";
      };

      var bars = modalEl.querySelectorAll(".telemetry .bar > span");
      var values = [power, speed, accel ? 100 / accel : 0];
      var maxes = [300, 350, 40];
      bars.forEach(function (bar, i) {
        var pct = Math.max(6, Math.min(100, (values[i] / maxes[i]) * 100));
        bar.style.width = "0%";
        requestAnimationFrame(function () {
          requestAnimationFrame(function () { bar.style.width = pct + "%"; });
        });
      });
      modalEl.querySelector(".spec-power").textContent = trigger.getAttribute("data-power") || "—";
      modalEl.querySelector(".spec-speed").textContent = trigger.getAttribute("data-speed") || "—";
      modalEl.querySelector(".spec-accel").textContent = trigger.getAttribute("data-accel") || "—";

      var cmp = modalEl.querySelector(".spec-compare");
      if (cmp) {
        cmp.onclick = function () {
          addToCompare(trigger);
          modal.hide();
        };
      }
      modal.show();
    });
  }

  /* ---------- compare drawer ---------- */
  var MAX_COMPARE = 3;
  var selected = [];

  function addToCompare(card) {
    var key = card.getAttribute("data-name");
    if (!key) { return; }
    if (selected.some(function (s) { return s.name === key; })) { return; }
    if (selected.length >= MAX_COMPARE) { selected.shift(); }
    selected.push({
      name: key,
      brand: card.getAttribute("data-brand") || "",
      image: card.getAttribute("data-spec-image") || card.getAttribute("data-image") || "",
      power: num(card.getAttribute("data-power")),
      speed: num(card.getAttribute("data-speed")),
      accel: num(card.getAttribute("data-accel")),
      price: num(card.getAttribute("data-price"))
    });
    renderCompare();
  }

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
    selected.forEach(function (s) {
      html += '<th class="text-white small">' + s.name + '</th>';
    });
    html += "</tr></thead><tbody>";

    rows.forEach(function (row) {
      var key = row[1], lowerWins = row[2];
      var values = selected.map(function (s) { return s[key]; });
      var best = lowerWins ? Math.min.apply(null, values) : Math.max.apply(null, values);
      html += '<tr><td class="text-muted small">' + row[0] + "</td>";
      selected.forEach(function (s) {
        var cls = s[key] === best ? ' class="win"' : "";
        var text = key === "price" ? "₹" + s[key].toLocaleString("en-IN") : s[key];
        html += "<td" + cls + ">" + (text || "—") + "</td>";
      });
      html += "</tr>";
    });
    html += "</tbody></table>";
    inner.innerHTML = html;
  }

  window.addToCompare = addToCompare;

  window.clearCompare = function () {
    selected = [];
    renderCompare();
  };
})();