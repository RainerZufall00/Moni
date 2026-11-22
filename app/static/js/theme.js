// Wird synchron im <head> geladen, damit beim Seitenaufbau nichts aufblitzt.
(function () {
  var KEY = "moni-theme";
  var COLORS = { light: "#f8fafc", dark: "#0f172a" };
  var root = document.documentElement;

  function read() {
    try {
      var v = localStorage.getItem(KEY);
      return v === "light" || v === "dark" ? v : "auto";
    } catch (e) {
      return "auto";
    }
  }

  function syncThemeColor(pref) {
    var metas = document.querySelectorAll('meta[name="theme-color"]');
    for (var i = 0; i < metas.length; i++) {
      var m = metas[i];
      if (!m.dataset.auto) m.dataset.auto = m.content;
      m.content = pref === "auto" ? m.dataset.auto : COLORS[pref];
    }
  }

  function apply(pref) {
    if (pref === "auto") delete root.dataset.theme;
    else root.dataset.theme = pref;
    root.dataset.themePref = pref;
    syncThemeColor(pref);
  }

  window.moniTheme = {
    get: read,
    set: function (pref) {
      try {
        if (pref === "auto") localStorage.removeItem(KEY);
        else localStorage.setItem(KEY, pref);
      } catch (e) { /* privater Modus: nur für diese Seite */ }
      apply(pref);
      document.dispatchEvent(new CustomEvent("moni:theme", { detail: pref }));
    },
    apply: apply,
  };

  apply(read());
})();
