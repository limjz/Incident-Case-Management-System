// Incident list filters: show or hide rows that are already on the page.
// Reads only data-status, data-severity and data-search attributes and never writes HTML.
(function () {
  "use strict";
  var box = document.querySelector("[data-incident-filter]");
  if (!box) return;
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr[data-status]"));
  var noMatch = document.querySelector("tr[data-no-match]");
  var count = document.querySelector("[data-filter-count]");
  var search = box.querySelector("[data-filter-search]");
  var checks = Array.prototype.slice.call(box.querySelectorAll("input[data-filter]"));

  function chosen(kind) {
    return checks.filter(function (c) { return c.getAttribute("data-filter") === kind && c.checked; })
                 .map(function (c) { return c.value; });
  }

  function apply() {
    var statuses = chosen("status"), severities = chosen("severity");
    var text = search.value.trim().toLowerCase();
    var shown = 0;
    rows.forEach(function (row) {
      var visible = statuses.indexOf(row.getAttribute("data-status")) !== -1 &&
                    severities.indexOf(row.getAttribute("data-severity")) !== -1 &&
                    (text === "" || row.getAttribute("data-search").indexOf(text) !== -1);
      row.hidden = !visible;
      if (visible) shown += 1;
    });
    noMatch.hidden = shown !== 0;
    count.textContent = shown === rows.length ? String(rows.length) : shown + " of " + rows.length;
  }

  checks.forEach(function (c) { c.addEventListener("change", apply); });
  search.addEventListener("input", apply);
  Array.prototype.slice.call(box.querySelectorAll("button[data-select]")).forEach(function (b) {
    b.addEventListener("click", function () {
      var kind = b.getAttribute("data-select"), on = b.getAttribute("data-value") === "all";
      checks.forEach(function (c) { if (c.getAttribute("data-filter") === kind) c.checked = on; });
      apply();
    });
  });
  box.hidden = false;
  apply();
})();
