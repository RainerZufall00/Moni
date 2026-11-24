(function () {
  // Texte je Sprache (die Seite setzt <html lang>, siehe Einstellungen → Sprache)
  var TEXTS = {
    de: { auto: "Automatisch", light: "Hell", dark: "Dunkel", theme: "Darstellung", toggle: "wechseln", copied: "Kopiert" },
    en: { auto: "Automatic", light: "Light", dark: "Dark", theme: "Appearance", toggle: "switch", copied: "Copied" }
  };
  var T = TEXTS[document.documentElement.lang] || TEXTS.de;
  var LABELS = { auto: T.auto, light: T.light, dark: T.dark };
  var NEXT = { auto: "light", light: "dark", dark: "auto" };

  function refreshThemeUi() {
    var pref = window.moniTheme.get();
    window.moniTheme.apply(pref); // theme-color-Metas sind jetzt geparst
    document.querySelectorAll("[data-theme-label]").forEach(function (el) {
      el.textContent = LABELS[pref];
    });
    document.querySelectorAll("[data-theme-toggle]").forEach(function (el) {
      el.setAttribute("aria-label", T.theme + ": " + LABELS[pref] + " (" + T.toggle + ")");
    });
    document.querySelectorAll('[data-theme-choice] input[name="theme"]').forEach(function (el) {
      el.checked = el.value === pref;
    });
  }

  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-theme-toggle]");
    if (btn) window.moniTheme.set(NEXT[window.moniTheme.get()]);
  });

  // Kopieren-Buttons: data-copy="#id"
  document.addEventListener("click", function (ev) {
    var btn = ev.target.closest("[data-copy]");
    if (!btn) return;
    var src = document.querySelector(btn.getAttribute("data-copy"));
    if (!src) return;
    var text = src.textContent.trim();
    var done = function () {
      var old = btn.dataset.label || btn.textContent;
      btn.dataset.label = old;
      btn.lastChild.textContent = " " + T.copied;
      setTimeout(function () { btn.lastChild.textContent = " " + old.trim(); }, 2000);
    };
    if (navigator.clipboard && window.isSecureContext) {
      navigator.clipboard.writeText(text).then(done, function () { selectText(src); });
    } else {
      selectText(src); // ohne HTTPS: markieren, damit man selbst kopieren kann
    }
  });

  function selectText(el) {
    var range = document.createRange();
    range.selectNodeContents(el);
    var sel = window.getSelection();
    sel.removeAllRanges();
    sel.addRange(range);
  }

  document.addEventListener("change", function (ev) {
    var input = ev.target.closest('[data-theme-choice] input[name="theme"]');
    if (input) window.moniTheme.set(input.value);
  });

  document.addEventListener("moni:theme", refreshThemeUi);

  // Hinweise nach ein paar Sekunden ausblenden
  document.addEventListener("htmx:afterSwap", function (ev) {
    if (ev.detail.target && ev.detail.target.id === "toast") {
      var toast = ev.detail.target.querySelector("[data-toast]");
      if (toast) setTimeout(function () { toast.remove(); }, 4500);
    }
  });

  // Offline-Seite: bei wiederhergestellter Verbindung neu laden
  window.addEventListener("online", function () {
    if (location.pathname === "/offline" || document.title.indexOf("Offline") === 0) location.reload();
  });

  if ("serviceWorker" in navigator && window.isSecureContext) {
    navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(function () {});
  }

  refreshThemeUi();
})();
