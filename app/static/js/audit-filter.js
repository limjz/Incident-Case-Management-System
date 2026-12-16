// Audit log filter: shows or hides rows that are already on the page.
// It reads only the data-outcome attribute and never writes HTML.
(function () {
  "use strict";
  var bar = document.querySelector("[data-audit-filter]");
  if (!bar) return;
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr[data-outcome]"));
  var buttons = Array.prototype.slice.call(bar.querySelectorAll("button[data-show]"));
  var count = bar.querySelector("[data-filter-count]");

  function apply(show) {
    var shown = 0;
    rows.forEach(function (row) {
      var visible = show === "all" || row.getAttribute("data-outcome") === show;
      row.hidden = !visible;
      if (visible) shown += 1;
    });
    buttons.forEach(function (b) {
      b.setAttribute("aria-pressed", String(b.getAttribute("data-show") === show));
    });
    count.textContent = shown + " of " + rows.length + " rows";
  }

  buttons.forEach(function (b) {
    b.addEventListener("click", function () { apply(b.getAttribute("data-show")); });
  });
  bar.hidden = false;
  apply("all");
})();
