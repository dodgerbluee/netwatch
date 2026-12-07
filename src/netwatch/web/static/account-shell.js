const navigation = [
  ['/', 'Devices', 'devices'],
  ['/networks', 'Networks', 'wifi'],
  ['/policies', 'Policies', 'shield'],
  ['/history', 'Activity', 'activity'],
];

class NetwatchShell extends HTMLElement {
  static observedAttributes = ['user', 'enforcement'];

  connectedCallback() {
    if (!this.header) this.build();
    this.update();
    this.listeners = new AbortController();
    const options = { signal: this.listeners.signal };
    const menus = [this.mobileMenu, this.profile];
    for (const menu of menus) {
      menu.addEventListener('keydown', event => {
        if (event.key !== 'Escape' || !menu.open) return;
        menu.open = false;
        menu.querySelector('summary').focus();
      }, options);
    }
    document.addEventListener('pointerdown', event => {
      for (const menu of menus) {
        if (!menu.contains(event.target)) menu.open = false;
      }
    }, options);
    window.addEventListener('pageshow', () => {
      for (const menu of menus) menu.open = false;
    }, options);
  }

  disconnectedCallback() {
    this.listeners?.abort();
  }

  attributeChangedCallback() {
    if (this.header) this.update();
  }

  build() {
    const path = location.pathname.replace(/\/$/, '') || '/';
    const section = path === '/mqtt' ? '/history' : path.startsWith('/device/') ? '/' : path;
    const title = path === '/settings' ? 'Settings' : path.startsWith('/device/')
      ? 'Device' : navigation.find(([url]) => url === section)?.[1];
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
        <details class="profile" hidden>
          <summary class="profile-trigger">
            <span class="avatar" aria-hidden="true"></span><span class="profile-name"></span>
            <span class="profile-mobile-label">Account</span>
            <span class="profile-chevron" aria-hidden="true"></span>
          </summary>
          <div class="profile-dropdown">
            <a href="/settings"${path === '/settings' ? ' aria-current="page"' : ''}>
              <span class="icon settings" aria-hidden="true"></span>Settings
            </a>
            <label class="theme-control">
              <span><span class="icon sun" aria-hidden="true"></span>Appearance</span>
              <select class="nw-select" data-theme-picker>
                <option value="system">System</option><option value="light">Light</option><option value="dark">Dark</option>
              </select>
            </label>
          </div>
        </details>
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
    this.mobileMenu = this.querySelector('.mobile-nav');
  }

  update() {
    const user = this.getAttribute('user') || '';
    this.profile.hidden = !user;
    this.profile.querySelector('summary').setAttribute('aria-label', 'Account menu for ' + user);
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
