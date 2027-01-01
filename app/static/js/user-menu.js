// Account menu (top right): closes on a click outside it or on Escape.
// It only opens and closes the <details> element and never writes HTML.
(function () {
  "use strict";
  var menu = document.querySelector("[data-user-menu]");
  if (!menu) return;
  document.addEventListener("click", function (e) {
    if (menu.open && !menu.contains(e.target)) menu.open = false;
  });
  document.addEventListener("keydown", function (e) {
    if (e.key === "Escape" && menu.open) {
      menu.open = false;
      menu.querySelector("summary").focus();
    }
  });
})();
