// Small progressive enhancements. Every page works without this file.
(function () {
  "use strict";

  // Close an open menu when you click elsewhere or press Escape.
  document.addEventListener("click", function (event) {
    document.querySelectorAll("details.menu[open]").forEach(function (menu) {
      if (!menu.contains(event.target)) { menu.removeAttribute("open"); }
    });
  });
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") {
      document.querySelectorAll("details.menu[open]").forEach(function (menu) { menu.removeAttribute("open"); });
    }
  });

  // Confirm before actions marked with data-confirm.
  document.addEventListener("click", function (event) {
    var el = event.target.closest("[data-confirm]");
    if (el && !window.confirm(el.getAttribute("data-confirm"))) {
      event.preventDefault();
    }
  });

  // Print the composite report.
  document.addEventListener("click", function (event) {
    if (event.target.closest("[data-print]")) {
      window.print();
    }
  });

  // Reload the period picker when the period type changes, so the period list matches it.
  document.addEventListener("change", function (event) {
    var el = event.target;
    if (el.hasAttribute && el.hasAttribute("data-autosubmit") && el.form) {
      var index = el.form.querySelector('[name="index"]');
      if (index) { index.value = ""; }
      el.form.submit();
    }
  });

  // Add another key-figure row on the report form.
  var add = document.getElementById("add-metric");
  var template = document.getElementById("metric-template");
  var holder = document.getElementById("metrics");
  if (add && template && holder) {
    add.addEventListener("click", function () {
      holder.appendChild(template.content.cloneNode(true));
      var inputs = holder.querySelectorAll(".metric-row:last-child input");
      if (inputs.length) { inputs[0].focus(); }
    });
  }

  // Warn about oversized files before the upload starts.
  var files = document.getElementById("files");
  if (files) {
    files.addEventListener("change", function () {
      var limit = 200 * 1024 * 1024;
      for (var i = 0; i < files.files.length; i++) {
        if (files.files[i].size > limit) {
          window.alert(files.files[i].name + " is larger than 200 MB. Choose a smaller file.");
          files.value = "";
          return;
        }
      }
    });
  }
})();