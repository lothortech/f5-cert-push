// Loaded before the page is drawn, so that the chosen theme and menu width never flash.
// The choice is kept in this browser only: theme = light | dark (nothing kept = follow the system).
(function () {
  var h = document.documentElement;
  h.classList.add('js');
  try {
    var t = localStorage.getItem('theme');
    if (t === 'light' || t === 'dark') h.setAttribute('data-theme', t);
    if (localStorage.getItem('rail') === 'collapsed') h.setAttribute('data-rail', 'collapsed');
  } catch (e) { /* storage is blocked: follow the system */ }
})();
