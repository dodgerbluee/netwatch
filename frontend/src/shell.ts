import { Component, ElementRef, computed, inject, viewChildren } from '@angular/core';
import { NgTemplateOutlet } from '@angular/common';
import { Api, messageOf } from './api';
import { isDark, setTheme } from './theme';
import { Toasts } from './ui';

@Component({
  selector: 'nw-avatar',
  inputs: ['name', 'url'],
  template: `@if (url) { <img [src]="url" alt=""> } @else { <span aria-hidden="true">{{ name.slice(0, 1).toUpperCase() }}</span> }`,
})
export class Avatar { name = ''; url = ''; }

@Component({
  selector: 'nw-shell',
  imports: [Avatar, NgTemplateOutlet],
  host: { '(document:pointerdown)': 'closeMenus($event)', '(window:pageshow)': 'closeMenus()' },
  template: `
    <a class="skip" href="#main">Skip to content</a>
    <aside class="sidebar">
      <a class="brand" href="/"><img src="/static/favicon.svg" width="36" height="36" alt="">Netwatch</a>
      <nav class="nav desktop-nav" aria-label="Main navigation"><ng-container [ngTemplateOutlet]="links" /></nav>
      @if (session(); as session) {
        <div class="enforcement" [class.enabled]="session.enforcement">
          <span class="dot" aria-hidden="true"></span>
          <div><strong>{{ enforcement() }}</strong><small>{{ session.enforcement ? 'Policy rules can auto-block' : 'Nothing is blocked automatically' }}</small></div>
        </div>
        <details #menu class="account" (keydown.escape)="escape($event)">
          <summary [attr.aria-label]="'Account menu for ' + name()">
            <nw-avatar [name]="name()" [url]="session.user.avatar" /><span class="account-name">{{ name() }}</span>
            <span class="chevron" aria-hidden="true"></span>
          </summary>
          <div class="account-menu">
            <button type="button" (click)="switchTheme()"><span class="icon sun" aria-hidden="true"></span>{{ dark() ? 'Light mode' : 'Dark mode' }}</button>
            <a href="/settings" [attr.aria-current]="path.startsWith('/settings') ? 'page' : null"><span class="icon settings" aria-hidden="true"></span>Settings</a>
            @if (session.user.is_admin) {
              <a href="/admin" [attr.aria-current]="path.startsWith('/admin') ? 'page' : null"><span class="icon shield" aria-hidden="true"></span>Admin</a>
            }
            <hr>
            <button type="button" (click)="signOut()"><span class="icon leave" aria-hidden="true"></span>Sign out</button>
            <div class="release">
              <a [href]="repository()" target="_blank" rel="noopener noreferrer" aria-label="Netwatch on GitHub"><span class="icon github" aria-hidden="true"></span>GitHub</a>
              <a class="version" [href]="session.releases_url" target="_blank" rel="noopener noreferrer" [attr.aria-label]="'Version ' + session.version + ', release notes'">{{ session.version }}<span class="icon tag" aria-hidden="true"></span></a>
            </div>
          </div>
        </details>
      }
      <details #menu class="mobile-nav" (keydown.escape)="escape($event)">
        <summary><span class="icon menu" aria-hidden="true"></span><span class="sr-only">Menu</span></summary>
        <nav class="nav" aria-label="Mobile navigation"><ng-container [ngTemplateOutlet]="links" /></nav>
      </details>
    </aside>
    @if (session(); as session) {
      <div class="mobile-enforcement" [class.enabled]="session.enforcement"><span class="dot" aria-hidden="true"></span>{{ enforcement() }}</div>
    }
    <ng-content />
    <ng-template #links>
      @for (link of navigation; track link.url) {
        <a [href]="link.url" [attr.aria-current]="link.url === section ? 'page' : null"><span [class]="'icon ' + link.icon" aria-hidden="true"></span>{{ link.label }}</a>
      }
    </ng-template>`,
})
export class Shell {
  private readonly api = inject(Api);
  private readonly toasts = inject(Toasts);
  private readonly menus = viewChildren<ElementRef<HTMLDetailsElement>>('menu');
  readonly path = location.pathname.replace(/\/$/, '') || '/';
  readonly section = this.path === '/mqtt' ? '/history' : this.path.startsWith('/device/') ? '/' : this.path;
  readonly navigation = [
    { url: '/', label: 'Devices', icon: 'devices' },
    { url: '/networks', label: 'Networks', icon: 'wifi' },
    { url: '/policies', label: 'Policies', icon: 'shield' },
    { url: '/history', label: 'Activity', icon: 'activity' },
  ];
  readonly session = this.api.session;
  readonly name = computed(() => this.session()?.user.username || '');
  readonly repository = computed(() => this.session()?.releases_url.replace(/\/releases$/, ''));
  readonly enforcement = computed(() => 'Enforcement ' + (this.session()?.enforcement ? 'on' : 'off'));
  readonly dark = computed(isDark);

  switchTheme(): void { setTheme(this.dark() ? 'light' : 'dark'); }

  async signOut(): Promise<void> {
    try {
      await this.api.send('POST', '/api/ui/sign-out');
      location.assign('/login');
    } catch (error) {
      this.toasts.show(messageOf(error), true);
    }
  }

  closeMenus(event?: Event): void {
    for (const { nativeElement: menu } of this.menus()) {
      if (!event || !menu.contains(event.target as Node)) menu.open = false;
    }
  }

  escape(event: Event): void {
    const menu = event.currentTarget as HTMLDetailsElement;
    if (!menu.open) return;
    menu.open = false;
    menu.querySelector('summary')?.focus();
  }
}
