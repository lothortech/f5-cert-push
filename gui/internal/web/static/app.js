// Everything works without this file; it adds the theme switch, the menu's state and the copy buttons.
(function () {
  var root = document.documentElement;
  function keep(k, v) { try { if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) { /* storage is blocked */ } }
  function kept(k) { try { return localStorage.getItem(k); } catch (e) { return null; } }

  // the theme switch: light, dark, or whatever the system uses
  function showTheme() {
    var now = root.getAttribute('data-theme') || 'system';
    document.querySelectorAll('[data-set-theme]').forEach(function (b) {
      b.setAttribute('aria-pressed', String(b.getAttribute('data-set-theme') === now));
    });
  }
  showTheme();

  // the menu groups stay open or closed from page to page; the current page's group is always open
  var closed = (kept('nav-closed') || '').split(',').filter(Boolean);
  document.querySelectorAll('.rail details').forEach(function (d) {
    var name = d.getAttribute('data-group');
    if (closed.indexOf(name) >= 0 && !d.querySelector('[aria-current]')) d.open = false;
    d.querySelector('summary').addEventListener('click', function () {
      closed = closed.filter(function (n) { return n !== name; });
      if (d.open) closed.push(name); // it is about to close
      keep('nav-closed', closed.join(',') || null);
    });
  });

  document.addEventListener('click', function (e) {
    var t = e.target.closest('[data-set-theme]');
    if (t) {
      var v = t.getAttribute('data-set-theme');
      if (v === 'system') { root.removeAttribute('data-theme'); keep('theme', null); } else { root.setAttribute('data-theme', v); keep('theme', v); }
      showTheme();
      return;
    }
    var m = e.target.closest('[data-menu]');
    if (m) {
      if (window.matchMedia('(max-width: 900px)').matches) {
        m.setAttribute('aria-expanded', String(root.classList.toggle('nav-open')));
      } else if (root.getAttribute('data-rail') === 'collapsed') {
        root.removeAttribute('data-rail'); keep('rail', null);
      } else {
        root.setAttribute('data-rail', 'collapsed'); keep('rail', 'collapsed');
      }
      return;
    }
    // a click elsewhere closes the account menu
    document.querySelectorAll('details.account[open]').forEach(function (d) { if (!d.contains(e.target)) d.open = false; });
    // copy buttons: a button names the element whose text it copies, data-copy="ID"
    var b = e.target.closest('[data-copy]');
    if (!b) return;
    var el = document.getElementById(b.getAttribute('data-copy'));
    if (!el) return;
    var text = el.value !== undefined ? el.value : el.textContent;
    var done = function () { var was = b.textContent; b.textContent = 'Copied'; setTimeout(function () { b.textContent = was; }, 1500); };
    if (navigator.clipboard && navigator.clipboard.writeText) { navigator.clipboard.writeText(text).then(done); }
    else { if (el.select) el.select(); document.execCommand('copy'); done(); }
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    document.querySelectorAll('details.account[open]').forEach(function (d) { d.open = false; });
    root.classList.remove('nav-open');
  });
})();
