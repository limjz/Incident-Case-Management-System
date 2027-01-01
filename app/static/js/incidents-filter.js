// Incident list filters: show or hide rows that are already on the page.
// Reads only data-status, data-severity and data-search attributes and never writes HTML.
// Shows 10 matching rows per page; page buttons are made with createElement and textContent.
(function () {
  "use strict";
  var box = document.querySelector("[data-incident-filter]");
  if (!box) return;
  var rows = Array.prototype.slice.call(document.querySelectorAll("tr[data-status]"));
  var noMatch = document.querySelector("tr[data-no-match]");
  var count = document.querySelector("[data-filter-count]");
  var search = box.querySelector("[data-filter-search]");
  var checks = Array.prototype.slice.call(box.querySelectorAll("input[data-filter]"));
  var pager = document.querySelector("[data-pager]");
  var pageInfo = document.querySelector("[data-page-info]");
  var pageCount = document.querySelector("[data-page-count]");
  var PER_PAGE = 10;
  var page = 1;

  function chosen(kind) {
    return checks.filter(function (c) { return c.getAttribute("data-filter") === kind && c.checked; })
                 .map(function (c) { return c.value; });
  }

  function drawPager(pages) {
    while (pager.firstChild) pager.removeChild(pager.firstChild);
    pager.hidden = pages < 2;
    for (var n = 1; n <= pages; n += 1) {
      var b = document.createElement("button");
      b.type = "button";
      b.textContent = String(n);
      b.setAttribute("aria-label", "Page " + n);
      if (n === page) b.setAttribute("aria-current", "page");
      b.addEventListener("click", (function (target) {
        return function () { page = target; show(); };
      })(n));
      pager.appendChild(b);
    }
  }

  function matching() {
    var statuses = chosen("status"), severities = chosen("severity");
    var text = search.value.trim().toLowerCase();
    return rows.filter(function (row) {
      return statuses.indexOf(row.getAttribute("data-status")) !== -1 &&
             severities.indexOf(row.getAttribute("data-severity")) !== -1 &&
             (text === "" || row.getAttribute("data-search").indexOf(text) !== -1);
    });
  }

  function show() {
    var match = matching();
    var pages = Math.max(1, Math.ceil(match.length / PER_PAGE));
    if (page > pages) page = pages;
    var start = (page - 1) * PER_PAGE, end = start + PER_PAGE;
    rows.forEach(function (row) { row.hidden = true; });
    match.forEach(function (row, i) { row.hidden = i < start || i >= end; });
    noMatch.hidden = match.length !== 0;
    count.textContent = match.length === rows.length ? String(rows.length) : match.length + " of " + rows.length;
    pageCount.textContent = String(pages);
    pageInfo.hidden = false;
    drawPager(pages);
  }

  function apply() { page = 1; show(); }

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
