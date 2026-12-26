(function () {
  var target = document.getElementById("dom-preview");
  if (!target) return;

  var params = new URLSearchParams(window.location.search);
  var rawHash = window.location.hash.replace(/^#/, "");
  var note = params.get("note");
  if (note === null && rawHash) {
    try {
      note = decodeURIComponent(rawHash);
    } catch (e) {
      note = rawHash;
    }
  }
  if (!note) return;

  var mode = target.getAttribute("data-mode") || "secure";
  if (mode === "vulnerable") {
    // Mode A: unsafe innerHTML DOM sink
    target.innerHTML = note;
  } else {
    // Mode B: safe textContent DOM sink
    target.textContent = note;
  }
})();
