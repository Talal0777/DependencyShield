// DependencyShield dashboard: select a package in the table or graph to show its details.
(function () {
  function select(name) {
    document.querySelectorAll(".findings:not(.pkg-table) tr[data-target]").forEach(function (row) {
      row.classList.toggle("active", row.dataset.target === name);
    });
    document.querySelectorAll(".detail").forEach(function (card) {
      card.classList.toggle("active", card.dataset.name === name);
    });
  }

  document.querySelectorAll("[data-target]").forEach(function (el) {
    el.addEventListener("click", function () {
      select(el.dataset.target);
      if (el.closest("svg") || el.closest(".pkg-table")) {
        var card = document.querySelector('.detail[data-name="' + el.dataset.target + '"]');
        if (card) card.scrollIntoView({ behavior: "smooth", block: "start" });
      }
    });
    el.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(el.dataset.target); }
    });
  });

  // Keyboard: up/down arrows move through the findings table.
  document.addEventListener("keydown", function (e) {
    if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
    var rows = Array.prototype.slice.call(document.querySelectorAll(".findings:not(.pkg-table) tr[data-target]"));
    var i = rows.findIndex(function (r) { return r.classList.contains("active"); });
    if (i < 0 || document.activeElement.tagName === "INPUT" || document.activeElement.tagName === "TEXTAREA") return;
    var next = rows[Math.min(rows.length - 1, Math.max(0, i + (e.key === "ArrowDown" ? 1 : -1)))];
    if (next) { e.preventDefault(); select(next.dataset.target); next.focus(); }
  });

  // Scan form: tabs and a busy state while the scan runs.
  document.querySelectorAll(".tabs button").forEach(function (tab) {
    tab.addEventListener("click", function () {
      document.querySelectorAll(".tabs button").forEach(function (t) { t.classList.toggle("on", t === tab); });
      document.querySelectorAll(".tab-panel").forEach(function (p) { p.hidden = p.id !== tab.dataset.panel; });
      var input = document.querySelector('input[name="source"]');
      if (input) input.value = tab.dataset.panel.replace("panel-", "");
    });
  });
  var form = document.querySelector("form.scan-form");
  if (form) {
    form.addEventListener("submit", function () {
      var btn = form.querySelector("button[type=submit]");
      btn.disabled = true;
      btn.textContent = "Scanning…";
    });
  }
})();
