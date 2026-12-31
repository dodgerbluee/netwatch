import { Component, OnDestroy, computed, inject, input, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { Api, messageOf } from './api';
import { copy, currentTab, values } from './settings';
import { Avatar } from './shell';
import { Confirm, Modal, Row, Toasts } from './ui';

interface Person {
  id: number;
  username: string;
  display_name: string;
  email: string;
  is_admin: boolean;
  is_disabled: boolean;
  last_login_at: string | null;
  has_password: boolean;
  can_sign_in: boolean;
  sso: string;
  avatar: string;
}

interface Provider {
  id: number;
  display_name: string;
  issuer_url: string;
  client_id: string;
  scopes: string;
  enabled: boolean;
  auto_register: boolean;
  default_admin: boolean;
  needs_secret: boolean;
}

interface Invite { id: number; note: string; is_admin: boolean; expires_at: string; created_by: string }

interface Copy { name: string; size: number; created_at: string }

interface SignIn {
  sessions: {
    session_lifetime_days: number;
    session_idle_hours: number;
    cookie_secure: boolean;
    cookie_samesite: string;
    external_url: string;
  };
  callback_url: string;
  providers: Provider[];
}

interface LogLine { time: string; level: string; message: string; detail: string }

/** Loads one list for a tab and keeps its loading and error states. */
class Loader<T> {
  readonly value = signal<T | null>(null);
  readonly error = signal('');
  constructor(private readonly fetcher: () => Promise<T>) { void this.load(); }

  async load(): Promise<void> {
    try {
      this.value.set(await this.fetcher());
      this.error.set('');
    } catch (error) {
      this.error.set(messageOf(error));
    }
  }
}

/** Goes into a form that lets someone in or makes an admin: a stolen session is not enough. */
@Component({
  selector: 'nw-own-password',
  host: { style: 'display: contents' },
  template: `
    @if (user().has_password) {
      <label>Your current password<input type="password" name="current_password" required autocomplete="current-password" aria-describedby="own-password-hint"></label>
      <small id="own-password-hint">{{ why() }} needs your own password.</small>
    } @else {
      <p class="message bad" role="status">{{ why() }} needs your own password, and you have none. Ask another administrator to set one under Admin > Users. On the server, netwatch reset-password {{ user().username }} does the same.</p>
    }`,
})
export class OwnPassword {
  private readonly api = inject(Api);
  readonly why = input.required<string>();
  readonly user = computed(() => this.api.session()!.user);
}

/** What is in the form that an event came from. */
const typed = (event: Event) => new FormData((event.target as HTMLInputElement).form!);

@Component({
  selector: 'nw-users',
  imports: [Avatar, Confirm, DatePipe, Modal, OwnPassword, Row],
  template: `
    <section class="panel section" aria-labelledby="users">
      <div class="section-heading"><h2 id="users">Users</h2><div class="inline"><button type="button" (click)="proof.set(''); inviting.set('new')">Invite</button><button type="button" class="primary" (click)="proof.set(''); adding.set(true)">Add user</button></div></div>
      @if (people.error()) { <p class="message bad" role="alert">{{ people.error() }}</p><button type="button" (click)="people.load()">Retry</button> }
      @for (person of people.value(); track person.id) {
        <button type="button" class="user-row" [attr.aria-label]="'Edit ' + nameOf(person)" (click)="proof.set(''); editing.set(person)">
          <nw-avatar [name]="nameOf(person)" [url]="person.avatar" />
          <span><strong>{{ nameOf(person) }}</strong>
            <small>{{ person.username }} · {{ person.last_login_at ? 'Last signed in ' + (person.last_login_at | date:'mediumDate') : 'Never signed in' }}</small></span>
          <span class="badges">
            @if (person.is_admin) { <span class="badge good">Admin</span> }
            @if (person.sso) { <span class="badge">SSO</span> }
            @if (!person.can_sign_in) { <span class="badge bad">Cannot sign in</span> }
            @if (person.is_disabled) { <span class="badge bad">Disabled</span> }
          </span>
        </button>
      } @empty { @if (!people.error()) { <p class="muted" role="status">Loading users…</p> } }
    </section>
    @if (invites.error()) { <p class="message bad" role="alert">{{ invites.error() }}</p> }
    @if (invites.value()?.length) {
      <section class="panel section" aria-labelledby="invites"><h2 id="invites">Open invites</h2>
        @for (invite of invites.value(); track invite.id) {
          <nw-row [heading]="invite.note || 'Invite'" [badge]="invite.is_admin ? 'Admin' : ''" [detail]="'Made by ' + invite.created_by + '. Works once, until ' + (invite.expires_at | date:'medium')">
            <button type="button" class="quiet destructive" [attr.aria-label]="'Cancel invite ' + invite.note" (click)="cancelling.set(invite)">Cancel invite</button></nw-row>
        }
      </section>
    }
    @if (inviting() === 'new') {
      <nw-modal heading="Invite someone" description="You get a link to send them. They choose their own username and password." action="Create link"
        [run]="createInvite" (input)="check($event)" (dismiss)="inviting.set('')">
        <label>Who is it for? (optional)<input name="note" maxlength="128" autocomplete="off"></label>
        <label class="check"><input type="checkbox" name="is_admin">Instance admin</label>
        @if (proof(); as why) { <nw-own-password [why]="why" /> }
      </nw-modal>
    } @else if (inviting()) {
      <nw-modal heading="Your invite link" description="Copy it now. It is not shown again. It works once and expires after 7 days." action="Copy link"
        [run]="copyInvite" (done)="inviting.set(''); toasts.show('Link copied.')" (dismiss)="inviting.set('')">
        <label>Link<input class="mono" readonly [value]="inviting()"></label>
      </nw-modal>
    }
    @if (cancelling(); as invite) {
      <nw-confirm heading="Cancel this invite?" description="The link stops working." action="Cancel invite" [run]="cancelInvite"
        (done)="cancelling.set(null); invites.load()" (dismiss)="cancelling.set(null)" />
    }
    @if (adding() || editing()) {
      @let person = editing();
      @let own = person?.id === me();
      <nw-modal [heading]="person ? 'Edit ' + nameOf(person) : 'Add user'" [action]="person ? 'Save' : 'Add user'" [run]="save" (input)="check($event)" (done)="saved()" (dismiss)="close()">
        @if (person && !person.can_sign_in) {
          <p class="message bad">No password, and no single sign-on that works. Set a password so this person can sign in.</p>
        }
        <label>Name<input name="display_name" [value]="person?.display_name ?? ''" maxlength="128" autocomplete="off"></label>
        @if (own) {
          <p class="muted">Change your username, email and password in <a href="/settings/account">Settings</a>.</p>
        } @else {
          <label>Username<input name="username" [value]="person?.username ?? ''" required minlength="2" maxlength="64" autocomplete="off" autocapitalize="none"></label>
          <label>Email<input type="email" name="email" [value]="person?.email ?? ''" maxlength="255" autocomplete="off"></label>
          <label>{{ person ? 'New password' : 'Password' }}<input type="password" name="password" [required]="!person" minlength="10" autocomplete="new-password" aria-describedby="user-password-hint"></label>
          <small id="user-password-hint">At least 10 characters.{{ person ? ' Leave blank to keep the current one. A new one signs them out.' : '' }}</small>
        }
        <label class="check"><input type="checkbox" name="is_admin" [checked]="person?.is_admin">Instance admin</label>
        @if (person && !own) {
          <label class="check"><input type="checkbox" name="is_disabled" [checked]="person.is_disabled">Disabled</label>
          <small>A disabled person is signed out and cannot sign in.</small>
        }
        @if (proof(); as why) { <nw-own-password [why]="why" /> }
        @if (person && !own) { <button extra type="button" class="quiet destructive" (click)="deleting.set(person)">Delete user</button> }
      </nw-modal>
    }
    @if (deleting(); as person) {
      <nw-confirm [heading]="'Delete ' + nameOf(person) + '?'" [description]="'This cannot be undone. To keep the account but stop them signing in, disable it instead.' + (person.is_admin ? ' Their unused invites stop working. If they know the debug key, replace it in Settings.' : '')"
        action="Delete user" [run]="remove" (done)="saved('User deleted.')" (dismiss)="deleting.set(null)" />
    }`,
})
export class UsersTab {
  private readonly api = inject(Api);
  readonly toasts = inject(Toasts);
  readonly invites = new Loader(() => this.api.request<Invite[]>('/api/ui/admin/invites'));
  /** Empty, 'new' while the form is open, then the link itself. */
  readonly inviting = signal('');
  readonly cancelling = signal<Invite | null>(null);
  /** Why the open form needs the admin's own password, or empty. The server decides again. */
  readonly proof = signal('');
  check(event: Event): void {
    const data = typed(event);
    const person = this.editing();
    this.proof.set(data.has('is_admin') && !person?.is_admin ? 'Making an admin'
      : person && data.get('password') ? "Changing someone's password" : '');
  }
  readonly createInvite = async (data: FormData) => {
    this.inviting.set((await this.api.send<{ url: string }>('POST', '/api/ui/admin/invites', values(data, [], ['is_admin']))).url);
    void this.invites.load();
  };
  readonly copyInvite = () => copy(this.inviting());
  readonly cancelInvite = () => this.api.send('DELETE', '/api/ui/admin/invites/' + this.cancelling()!.id);
  readonly people = new Loader(() => this.api.request<Person[]>('/api/ui/admin/users'));
  readonly me = computed(() => this.api.session()?.user.id);
  readonly adding = signal(false);
  readonly editing = signal<Person | null>(null);
  readonly deleting = signal<Person | null>(null);
  readonly nameOf = (person: Person) => person.display_name || person.username;

  readonly save = (data: FormData) => {
    const person = this.editing();
    const { username, email } = person ?? { username: '', email: '' };
    const body = { username, email, ...values(data, [], ['is_admin', 'is_disabled']) };
    return this.api.send(person ? 'PUT' : 'POST', '/api/ui/admin/users' + (person ? '/' + person.id : ''), body);
  };
  readonly remove = () => this.api.send('DELETE', '/api/ui/admin/users/' + this.deleting()!.id);

  close(): void {
    this.adding.set(false);
    this.editing.set(null);
    this.deleting.set(null);
  }

  saved(message = 'Saved.'): void {
    this.close();
    this.toasts.show(message);
    void this.people.load();
    void this.api.refreshSession().catch(() => {});
  }
}

@Component({
  selector: 'nw-sign-in',
  imports: [Confirm, Modal, OwnPassword, Row],
  template: `
    @if (data.error()) { <p class="message bad" role="alert">{{ data.error() }}</p><button type="button" (click)="data.load()">Retry</button> }
    @if (data.value(); as data) {
      <section class="panel section" aria-labelledby="ways"><h2 id="ways">Ways to sign in</h2>
        <nw-row heading="Password" badge="On" tone="good" detail="Always available, so nobody is locked out when single sign-on is down." />
        <nw-row heading="Sessions" [detail]="'End after ' + data.sessions.session_lifetime_days + ' days' + (data.sessions.session_idle_hours ? ', or ' + data.sessions.session_idle_hours + ' hours without use.' : '.')">
          <button type="button" aria-label="Edit sessions" (click)="sessions.set(true)">Edit</button></nw-row>
      </section>
      <section class="panel section" aria-labelledby="sso">
        <div class="section-heading"><h2 id="sso">Single sign-on</h2><button type="button" (click)="proof.set(true); adding.set(true)">Add provider</button></div>
        @for (provider of data.providers; track provider.id) {
          <nw-row [heading]="provider.display_name" [badge]="provider.needs_secret ? 'Needs its secret' : provider.enabled ? 'On' : 'Off'" [tone]="provider.needs_secret ? 'bad' : provider.enabled ? 'good' : ''"
            [detail]="provider.needs_secret ? 'The saved client secret cannot be read, so nobody can sign in this way. Edit it and enter the secret again.' : provider.issuer_url">
            <button type="button" [attr.aria-label]="'Test ' + provider.display_name" [disabled]="testing()" (click)="test(provider)">Test</button>
            <button type="button" [attr.aria-label]="'Edit ' + provider.display_name" (click)="proof.set(false); editing.set(provider)">Edit</button>
            <button type="button" class="quiet destructive" [attr.aria-label]="'Remove ' + provider.display_name" (click)="removing.set(provider)">Remove</button>
          </nw-row>
        } @empty { <p class="muted">No providers yet. Any OpenID Connect service works.</p> }
        <nw-row heading="Callback address" [detail]="data.callback_url"><button type="button" aria-label="Copy callback address" (click)="copy(data.callback_url)">Copy</button></nw-row>
      </section>
      @if (sessions()) {
        <nw-modal heading="Edit sessions" [run]="saveSessions" (done)="saved()" (dismiss)="close()">
          <label>Days before signing in again<input type="number" name="session_lifetime_days" [value]="data.sessions.session_lifetime_days" required min="1" max="365"></label>
          <label>Hours without use before signing out<input type="number" name="session_idle_hours" [value]="data.sessions.session_idle_hours" required min="0" max="8760" aria-describedby="idle-hint"></label>
          <small id="idle-hint">0 turns this off.</small>
          <label>Address people use<input type="url" name="external_url" [value]="data.sessions.external_url" placeholder="https://netwatch.example.com" aria-describedby="address-hint"></label>
          <small id="address-hint">Used for the callback address. Empty means the address in the browser.</small>
          <label class="check"><input type="checkbox" name="cookie_secure" [checked]="data.sessions.cookie_secure">Only stay signed in over HTTPS</label>
          <label>Cookies from other sites<select class="nw-select" name="cookie_samesite">
            @for (item of sameSite; track item[0]) { <option [value]="item[0]" [selected]="data.sessions.cookie_samesite === item[0]">{{ item[1] }}</option> }
          </select></label>
        </nw-modal>
      }
    } @else if (!data.error()) { <p class="muted" role="status">Loading sign-in settings…</p> }
    @if (adding() || editing()) {
      @let provider = editing();
      <nw-modal #modal [heading]="provider ? 'Edit ' + provider.display_name : 'Add provider'" [action]="provider ? 'Save' : 'Add provider'" [run]="save" (input)="check($event)" (done)="saved()" (dismiss)="close()">
        <label>Name on the button<input name="display_name" [value]="provider?.display_name ?? ''" required maxlength="128"></label>
        <label>Issuer address<input type="url" name="issuer_url" [value]="provider?.issuer_url ?? ''" required maxlength="512" placeholder="https://id.example.com"></label>
        <label>Client ID<input name="client_id" [value]="provider?.client_id ?? ''" required maxlength="255" autocomplete="off"></label>
        <label>Client secret<input type="password" name="client_secret" [required]="!provider || provider.needs_secret" autocomplete="off" aria-describedby="client-hint"></label>
        <small id="client-hint">{{ provider?.needs_secret ? 'The saved secret cannot be read. Enter it again.' : provider ? 'Saved. Leave blank to keep it. A new address needs it again.' : 'Stored encrypted and never shown again.' }}</small>
        <label>Scopes<input name="scopes" [value]="provider?.scopes ?? 'openid,profile,email'" required></label>
        <label class="check"><input type="checkbox" name="enabled" [checked]="provider?.enabled ?? true">Show on the sign-in page</label>
        <label class="check"><input type="checkbox" name="auto_register" [checked]="provider?.auto_register">Create accounts for new people</label>
        <label class="check"><input type="checkbox" name="default_admin" [checked]="provider?.default_admin">Make those people admins</label>
        @if (proof()) { <nw-own-password why="Changing how people sign in" /> }
        <button extra type="button" (click)="modal.attempt('try', tryForm)">{{ modal.busy() === 'try' ? 'Testing…' : 'Test' }}</button>
      </nw-modal>
    }
    @if (removing(); as provider) {
      <nw-confirm [heading]="'Remove ' + provider.display_name + '?'" description="People who only sign in this way need a password first. Set one under Users."
        action="Remove" [run]="remove" (done)="saved()" (dismiss)="close()" />
    }`,
})
export class SignInTab {
  private readonly api = inject(Api);
  private readonly toasts = inject(Toasts);
  readonly data = new Loader(() => this.api.request<SignIn>('/api/ui/admin/sign-in'));
  readonly sessions = signal(false);
  readonly adding = signal(false);
  readonly editing = signal<Provider | null>(null);
  readonly removing = signal<Provider | null>(null);
  readonly testing = signal(false);
  readonly sameSite = [['lax', 'Only when following a link (usual)'], ['strict', 'Never'], ['none', 'Always (needs HTTPS)']];

  close(): void {
    this.sessions.set(false);
    this.adding.set(false);
    this.editing.set(null);
    this.removing.set(null);
  }

  saved(): void {
    this.close();
    this.toasts.show('Saved.');
    void this.data.load();
  }

  /** Whether the open form lets someone new in. The server decides again. */
  readonly proof = signal(false);
  check(event: Event): void {
    const data = typed(event);
    const old = this.editing();
    const address = (value: unknown) => String(value).trim().replace(/\/+$/, '');
    const admins = data.has('default_admin');
    this.proof.set(!old || address(data.get('issuer_url')) !== address(old.issuer_url) || String(data.get('client_id')).trim() !== old.client_id
      || !!data.get('client_secret') || data.has('enabled') && !old.enabled
      || admins !== old.default_admin || admins && data.has('auto_register') !== old.auto_register);
  }

  readonly saveSessions = (data: FormData) => {
    const secure = data.has('cookie_secure');
    if (secure && !this.data.value()!.sessions.cookie_secure && !isSecureContext) {
      throw new Error('This page is not on HTTPS, so that would sign you out for good. Open Netwatch at its HTTPS address first.');
    }
    if (!secure && data.get('cookie_samesite') === 'none') throw new Error('Allowing other sites needs the HTTPS option too.');
    return this.api.send('PUT', '/api/ui/admin/sign-in', values(data, ['session_lifetime_days', 'session_idle_hours'], ['cookie_secure']));
  };
  readonly save = (data: FormData) => this.api.send(this.editing() ? 'PUT' : 'POST',
    '/api/ui/admin/providers' + (this.editing() ? '/' + this.editing()!.id : ''), values(data, [], ['enabled', 'auto_register', 'default_admin']));
  readonly remove = () => this.api.send('DELETE', '/api/ui/admin/providers/' + this.removing()!.id);
  readonly tryForm = (data: FormData) => this.ask(String(data.get('issuer_url')));

  private async ask(issuer_url: string): Promise<string> {
    return (await this.api.send<{ message: string }>('POST', '/api/ui/admin/providers/test', { issuer_url })).message;
  }

  async test(provider: Provider): Promise<void> {
    this.testing.set(true);
    try { this.toasts.show(`${provider.display_name}: ${await this.ask(provider.issuer_url)}`); }
    catch (error) { this.toasts.show(`${provider.display_name}: ${messageOf(error)}`, true); }
    finally { this.testing.set(false); }
  }

  async copy(value: string): Promise<void> {
    try { await copy(value); this.toasts.show('Copied.'); }
    catch (error) { this.toasts.show(messageOf(error), true); }
  }
}

@Component({
  selector: 'nw-logs',
  imports: [DatePipe],
  template: `
    <section class="panel section" aria-labelledby="logs">
      <div class="section-heading"><h2 id="logs">Logs</h2>
        <div class="inline">
          <select class="nw-select" aria-label="Show" (change)="show($any($event.target).value)">
            <option value="debug">Everything</option><option value="warning">Warnings</option><option value="error">Errors</option>
          </select>
          <button type="button" (click)="paused.set(!paused())">{{ paused() ? 'Resume' : 'Pause' }}</button>
        </div></div>
      @if (lines.error()) { <p class="message bad" role="alert">{{ lines.error() }}</p> }
      <ol class="logs" tabindex="0" aria-label="Log messages, newest first">
        @for (line of lines.value(); track $index) {
          <li><time [attr.datetime]="line.time">{{ line.time | date:'MMM d, HH:mm:ss' }}</time>
            <span class="badge" [class.bad]="line.level === 'error' || line.level === 'critical'" [class.flagged]="line.level === 'warning'">{{ line.level }}</span>
            <code>{{ line.message }}@if (line.detail) { <small>{{ line.detail }}</small> }</code></li>
        } @empty { <li class="muted">{{ lines.value() ? 'Nothing here since Netwatch started.' : 'Loading…' }}</li> }
      </ol>
    </section>`,
})
export class LogsTab implements OnDestroy {
  private readonly api = inject(Api);
  private readonly level = signal('debug');
  readonly paused = signal(false);
  readonly lines = new Loader(() => this.api.request<LogLine[]>('/api/ui/admin/logs?level=' + this.level()));
  private readonly timer = setInterval(() => { if (!this.paused() && !document.hidden) void this.lines.load(); }, 3000);

  show(level: string): void {
    this.level.set(level);
    void this.lines.load();
  }

  ngOnDestroy(): void { clearInterval(this.timer); }
}

@Component({
  selector: 'nw-backups',
  imports: [Confirm, DatePipe, Modal, OwnPassword, Row],
  template: `
    <section class="panel section" aria-labelledby="backups"><h2 id="backups">Backups</h2>
      <nw-row heading="Export" detail="Downloads the whole database, passwords for other services included. Keep it somewhere private.">
        <a class="button" href="/export" download>Export database</a></nw-row>
      <nw-row heading="Import" detail="Replaces everything here with an exported database.">
        <button type="button" (click)="importing.set(true)">Import database</button></nw-row>
    </section>
    @if (copies.error()) { <p class="message bad" role="alert">{{ copies.error() }}</p> }
    @if (copies.value()?.length) {
      <section class="panel section" aria-labelledby="copies"><h2 id="copies">Copies on the server</h2>
        <p class="muted">Made before an upgrade or an import, so you can go back. Passwords and sign-ins may be readable in them. Delete them once everything works.</p>
        @for (copy of copies.value(); track copy.name) {
          <nw-row [heading]="copy.name" [detail]="(copy.created_at | date:'medium') + ' · ' + size(copy.size)">
            <button type="button" class="quiet destructive" [attr.aria-label]="'Delete ' + copy.name" (click)="deleting.set(copy)">Delete</button></nw-row>
        }
      </section>
    }
    @if (deleting(); as copy) {
      <nw-confirm heading="Delete this copy?" description="You can no longer go back to it. The database in use is not touched." action="Delete copy" [run]="remove"
        (done)="deleting.set(null); toasts.show('Copy deleted.'); copies.load()" (dismiss)="deleting.set(null)" />
    }
    @if (importing()) {
      <nw-modal heading="Import database" description="This replaces devices, policies, activity, users and settings. You may have to sign in again."
        action="Import and replace" busyAction="Importing…" [danger]="true" [run]="run" (done)="leave()" (dismiss)="importing.set(false)">
        <label>Database file<input type="file" name="snapshot" accept=".db,.sqlite,.sqlite3" required></label>
        <label>Type REPLACE to confirm<input name="confirm" required autocomplete="off"></label>
        <nw-own-password why="Replacing everyone's accounts" />
      </nw-modal>
    }`,
})
export class BackupsTab {
  private readonly api = inject(Api);
  readonly toasts = inject(Toasts);
  readonly copies = new Loader(() => this.api.request<Copy[]>('/api/ui/admin/backups'));
  readonly deleting = signal<Copy | null>(null);
  readonly remove = () => this.api.send('DELETE', '/api/ui/admin/backups/' + encodeURIComponent(this.deleting()!.name));
  readonly size = (bytes: number) => bytes < 1e6 ? Math.ceil(bytes / 1e3) + ' kB' : (bytes / 1e6).toFixed(1) + ' MB';
  readonly importing = signal(false);
  readonly run = (data: FormData) => this.api.send('POST', '/import', data);

  leave(): void {
    this.importing.set(false);
    setTimeout(() => location.assign('/'));
  }
}

@Component({
  selector: 'nw-admin',
  imports: [BackupsTab, LogsTab, SignInTab, UsersTab],
  template: `
    <div class="page-heading"><h1>Admin</h1></div>
    <nav class="tabbar" aria-label="Admin sections">
      @for (item of tabs; track item.id) { <a [href]="'/admin/' + item.id" [attr.aria-current]="item.id === tab ? 'page' : null">{{ item.label }}</a> }
    </nav>
    @switch (tab) {
      @case ('users') { <nw-users /> }
      @case ('sign-in') { <nw-sign-in /> }
      @case ('logs') { <nw-logs /> }
      @case ('backups') { <nw-backups /> }
    }`,
})
export class Admin {
  readonly tabs = [
    { id: 'users', label: 'Users' }, { id: 'sign-in', label: 'Sign-in' },
    { id: 'logs', label: 'Logs' }, { id: 'backups', label: 'Backups' },
  ];
  readonly tab = currentTab(this.tabs);
}
