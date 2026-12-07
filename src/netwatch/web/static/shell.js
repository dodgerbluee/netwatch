const navigation = [
  ['/', 'Devices', 'devices'],
  ['/networks', 'Networks', 'wifi'],
  ['/policies', 'Policies', 'shield'],
  ['/history', 'Activity', 'activity'],
  ['/settings', 'Settings', 'settings'],
];

class NetwatchShell extends HTMLElement {
  static observedAttributes = ['user', 'enforcement'];

  connectedCallback() {
    if (!this.header) this.build();
    this.update();
  }

  attributeChangedCallback() {
    if (this.header) this.update();
  }

  build() {
    const path = location.pathname.replace(/\/$/, '') || '/';
    const section = path === '/mqtt' ? '/history' : path.startsWith('/device/') ? '/' : path;
    const title = path.startsWith('/device/') ? 'Device' : navigation.find(([url]) => url === section)?.[1];
    const links = navigation.map(([url, label, icon]) =>
      `<a href="${url}"${url === section ? ' aria-current="page"' : ''}>
        <span class="icon ${icon}" aria-hidden="true"></span>${label}
      </a>`
    ).join('');

    const chrome = document.createElement('template');
    chrome.innerHTML = `
      <a class="skip" href="#main">Skip to content</a>
      <aside class="sidebar">
        <a class="brand" href="/"><img src="/static/favicon.svg" width="36" height="36" alt="">Netwatch</a>
        <nav class="nav desktop-nav" aria-label="Main navigation">${links}</nav>
        <div class="sidebar-foot">
          <div class="enforcement" hidden>
            <span class="dot" aria-hidden="true"></span>
            <div><strong></strong><small></small></div>
          </div>
        </div>
        <details class="mobile-nav">
          <summary><span class="icon menu" aria-hidden="true"></span><span class="sr-only">Menu</span></summary>
          <nav class="nav" aria-label="Mobile navigation">${links}</nav>
        </details>
      </aside>
      <header class="topbar">
        <span class="location">${title ?? ''}</span>
        <div class="tools">
          <label class="theme-control">
            <span class="icon sun" aria-hidden="true"></span><span class="sr-only">Appearance</span>
            <select class="nw-select" data-theme-picker>
              <option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option>
            </select>
          </label>
          <a class="profile" href="/settings" hidden>
            <span class="avatar" aria-hidden="true"></span><span class="profile-name"></span>
          </a>
        </div>
      </header>
      <div class="mobile-enforcement" hidden>
        <span class="dot" aria-hidden="true"></span><span></span>
      </div>`;
    this.prepend(chrome.content);
    this.header = this.querySelector('.topbar');
    this.header.querySelector('[data-theme-picker]').value =
      document.documentElement.dataset.theme || 'system';
    this.profile = this.querySelector('.profile');
    this.enforcement = this.querySelector('.enforcement');
    this.mobileEnforcement = this.querySelector('.mobile-enforcement');
    const menu = this.querySelector('.mobile-nav');
    menu.addEventListener('keydown', event => {
      if (event.key !== 'Escape' || !menu.open) return;
      menu.open = false;
      menu.querySelector('summary').focus();
    });
    window.addEventListener('pageshow', () => { menu.open = false; });
  }

  update() {
    const user = this.getAttribute('user') || '';
    this.profile.hidden = !user;
    this.profile.setAttribute('aria-label', 'Account settings for ' + user);
    this.profile.querySelector('.avatar').textContent = user.slice(0, 1).toUpperCase();
    this.profile.querySelector('.profile-name').textContent = user;

    const enabled = this.getAttribute('enforcement');
    const label = 'Enforcement ' + (enabled === 'true' ? 'on' : 'off');
    for (const indicator of [this.enforcement, this.mobileEnforcement]) {
      indicator.hidden = enabled === null;
      indicator.classList.toggle('enabled', enabled === 'true');
    }
    this.mobileEnforcement.lastElementChild.textContent = label;
    this.enforcement.querySelector('strong').textContent = label;
    this.enforcement.querySelector('small').textContent = enabled === 'true'
      ? 'Policy rules can auto-block' : 'Automatic blocking is disabled';
  }
}

customElements.define('nw-shell', NetwatchShell);
