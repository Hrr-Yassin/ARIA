// Applies the Mission Control theme preference to standalone pages before first paint, and wires
// an optional #theme-toggle button. The preference lives in the same localStorage record Mission
// Control reads ("aria.mission.preferences"), so both surfaces always agree.
(function () {
  var key = 'aria.mission.preferences';
  var root = document.documentElement;
  function read() {
    try {
      var value = JSON.parse(localStorage.getItem(key) || '{}');
      return value && typeof value === 'object' && !Array.isArray(value) ? value : {};
    } catch (error) {
      return {};
    }
  }
  function resolve(preference) {
    if (preference.theme === 'light' || preference.theme === 'dark') return preference.theme;
    if (preference.theme === 'system') return matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark';
    return 'dark';
  }
  function apply() {
    // Mission Control drives the theme of an embedded workspace itself.
    if (root.dataset.missionEmbedded) return root.dataset.theme || 'dark';
    var theme = resolve(read());
    root.dataset.theme = theme;
    root.style.colorScheme = theme;
    label();
    return theme;
  }
  var icons = {
    sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8ZM12 2v2m0 16v2M4.9 4.9l1.4 1.4m11.4 11.4 1.4 1.4M2 12h2m16 0h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
    moon: 'M20 14.5A8 8 0 0 1 9.5 4 8 8 0 1 0 20 14.5Z'
  };
  function label() {
    var button = document.getElementById('theme-toggle');
    if (!button) return;
    var light = root.dataset.theme === 'light';
    var text = light ? 'Switch to dark theme' : 'Switch to light theme';
    button.setAttribute('aria-label', text);
    button.title = text;
    var path = button.querySelector('path');
    if (path) path.setAttribute('d', light ? icons.moon : icons.sun);
  }
  function toggle() {
    var preference = read();
    preference.theme = root.dataset.theme === 'light' ? 'dark' : 'light';
    try { localStorage.setItem(key, JSON.stringify(preference)); } catch (error) { /* storage unavailable: theme still flips */ }
    root.dataset.theme = preference.theme;
    root.style.colorScheme = preference.theme;
    label();
  }
  apply();
  window.addEventListener('storage', function (event) { if (event.key === key) apply(); });
  matchMedia('(prefers-color-scheme: light)').addEventListener('change', apply);
  document.addEventListener('DOMContentLoaded', function () {
    var button = document.getElementById('theme-toggle');
    if (button) button.addEventListener('click', toggle);
    label();
  });
})();
