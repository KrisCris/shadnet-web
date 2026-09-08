// Confirmation for destructive admin actions. External file rather than an
// inline onclick because the page's CSP only allows script-src 'self'.
document.addEventListener('click', function (event) {
  var el = event.target.closest('[data-confirm]');
  if (!el) return;
  if (!window.confirm(el.getAttribute('data-confirm'))) {
    event.preventDefault();
    event.stopPropagation();
  }
});
