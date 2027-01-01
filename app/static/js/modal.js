// Pop-up windows (<dialog>): a link with data-open-dialog="<id>" opens that dialog instead of
// going to its page. Without <dialog> support or JavaScript, the link still opens the full page.
// Closes on Cancel, the X button, Escape (built into <dialog>) or a click on the dimmed backdrop.
// It only opens and closes dialogs and never writes HTML.
(function () {
  "use strict";
  Array.prototype.slice.call(document.querySelectorAll("[data-open-dialog]")).forEach(function (link) {
    var dialog = document.getElementById(link.getAttribute("data-open-dialog"));
    if (!dialog || typeof dialog.showModal !== "function") return;
    link.addEventListener("click", function (e) {
      e.preventDefault();
      dialog.showModal();
      var first = dialog.querySelector("input:not([type=hidden]), textarea, select");
      if (first) first.focus();
    });
    Array.prototype.slice.call(dialog.querySelectorAll("[data-close-dialog]")).forEach(function (b) {
      b.addEventListener("click", function () { dialog.close(); });
    });
    dialog.addEventListener("click", function (e) {
      if (e.target === dialog) dialog.close();   // a click on the backdrop lands on the dialog itself
    });
  });
})();
