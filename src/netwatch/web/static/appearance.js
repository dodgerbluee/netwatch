(() => {
  const preference = () => {
    try { return localStorage.getItem('netwatch-theme') || 'system'; }
    catch { return 'system'; }
  };
  const apply = value => {
    document.documentElement.dataset.theme = ['light', 'dark'].includes(value) ? value : 'system';
  };
  const sync = () => {
    apply(preference());
    for (const picker of document.querySelectorAll('[data-theme-picker]')) {
      picker.value = document.documentElement.dataset.theme;
    }
  };

  apply(preference());
  document.addEventListener('DOMContentLoaded', sync);
  window.addEventListener('pageshow', sync);
  document.addEventListener('change', event => {
    const picker = event.target;
    if (!(picker instanceof HTMLSelectElement) || !picker.matches('[data-theme-picker]')) return;
    apply(picker.value);
    try { localStorage.setItem('netwatch-theme', picker.value); }
    catch {}
  });
})();
