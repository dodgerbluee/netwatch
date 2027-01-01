import { Component, computed, inject, signal, viewChild } from '@angular/core';
import { DatePipe } from '@angular/common';
import { Api, Connection, messageOf } from './api';
import { AvatarField } from './avatar';
import { Connections } from './connections';
import { Avatar } from './shell';
import { Theme, setTheme, theme } from './theme';
import { Confirm, Modal, Row, Toasts } from './ui';

interface Integration {
  state: 'on' | 'off' | 'error';
  error: string;
  saved: boolean;
  has_secret: boolean;
  values: Record<string, string | number | boolean>;
}

type Integrations = Record<'unifi' | 'mqtt' | 'opnsense' | 'api', Integration>;

/** Turns a form into JSON, using the input types to pick numbers and yes or no. */
export function values(data: FormData, numbers: string[] = [], flags: string[] = []): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  data.forEach((value, name) => result[name] = numbers.includes(name) ? Number(value) : String(value));
  for (const name of flags) result[name] = data.has(name);
  return result;
}

@Component({
  selector: 'nw-integrations',
  imports: [Row, Modal, Confirm],
  template: `
    <section class="panel section" aria-labelledby="integrations">
      <h2 id="integrations">Integrations</h2>
      @if (error()) {
        <p class="message bad" role="alert">{{ error() }}</p><button type="button" (click)="load()">Retry</button>
      } @else if (all(); as all) {
        @for (service of services; track service.id) {
          @let item = all[service.id];
          <nw-row [heading]="service.name" [badge]="badges[item.state]" [tone]="item.state === 'on' ? 'good' : item.state === 'error' ? 'bad' : ''"
            [detail]="item.error || (item.saved ? $any(item.values['host']) : service.purpose)">
            @if (item.saved) {
              <button type="button" [attr.aria-label]="'Test ' + service.name" [disabled]="!!testing()" (click)="test(service)">{{ testing() === service.id ? 'Testing…' : 'Test' }}</button>
              <button type="button" [attr.aria-label]="'Edit ' + service.name" (click)="editing.set(service.id)">Edit</button>
              <button type="button" class="quiet destructive" [attr.aria-label]="'Remove ' + service.name" (click)="removing.set(service)">Remove</button>
            } @else {
              <button type="button" [attr.aria-label]="'Set up ' + service.name" (click)="editing.set(service.id)">Set up</button>
            }
          </nw-row>
        }
        <nw-row heading="Debug API" [badge]="badges[all.api.state]" [tone]="all.api.state === 'on' ? 'good' : all.api.state === 'error' ? 'bad' : ''"
          [detail]="all.api.error || 'Read-only state for troubleshooting at /api/debug, with a key.'">
          <button type="button" (click)="keyAction.set('create')">{{ all.api.state === 'off' ? 'Create key' : 'Replace key' }}</button>
          @if (all.api.state !== 'off') { <button type="button" class="quiet destructive" (click)="keyAction.set('revoke')">Revoke key</button> }
        </nw-row>
      } @else { <p class="muted" role="status">Loading integrations…</p> }
    </section>

    @if (editing(); as id) {
      @let item = all()![id];
      @let value = item.values;
      <nw-modal #modal [heading]="(item.saved ? 'Edit ' : 'Set up ') + nameOf(id)" [run]="save" (done)="saved()" (dismiss)="editing.set(null)">
        @if (item.error) { <p class="message bad">{{ item.error }}</p> }
        <label>{{ id === 'mqtt' ? 'Broker address' : 'Address' }}
          <input name="host" [value]="value['host']" required maxlength="255" autocapitalize="none" [placeholder]="id === 'mqtt' ? 'mqtt.example.com' : 'https://' + id + '.example.com'"></label>
        @if (id === 'mqtt') { <label>Port<input type="number" name="port" [value]="value['port']" required min="1" max="65535"></label> }
        @if (id === 'opnsense') {
          <label>API key<input name="api_key" [required]="!item.has_secret" autocomplete="off" aria-describedby="secret-hint"></label>
          <label>API secret<input type="password" name="api_secret" [required]="!item.has_secret" autocomplete="off" aria-describedby="secret-hint"></label>
        } @else {
          <label>Username<input name="username" [value]="value['username']" [required]="id === 'unifi'" autocomplete="off" autocapitalize="none"></label>
          <label>Password<input type="password" name="password" [required]="id === 'unifi' && !item.has_secret" autocomplete="new-password" aria-describedby="secret-hint"></label>
        }
        <small id="secret-hint">{{ item.has_secret ? 'Saved. Leave blank to keep it. A new address needs it again.' : id === 'mqtt' ? 'Leave both empty if the broker is open.' : 'Stored encrypted and never shown again.' }}</small>
        @if (id === 'unifi') {
          <label>Site<input name="site" [value]="value['site']" required></label>
          <label>Seconds to watch before blocking<input type="number" name="bootstrap_grace_seconds" [value]="value['bootstrap_grace_seconds']" required min="0" max="3600" aria-describedby="grace-hint"></label>
          <small id="grace-hint">After Netwatch starts, it only observes for this long.</small>
        }
        @if (id === 'opnsense') { <label>Seconds between checks<input type="number" name="poll_interval_seconds" [value]="value['poll_interval_seconds']" required min="30" max="86400"></label> }
        @if (id === 'mqtt') {
          <details class="disclosure"><summary>Topics and client name</summary><div class="stack">
            <label>Discovery prefix<input name="discovery_prefix" [value]="value['discovery_prefix']"></label>
            <label>Base topic<input name="base_topic" [value]="value['base_topic']"></label>
            <label>Client name<input name="client_id" [value]="value['client_id']"></label>
          </div></details>
        } @else {
          <label class="check"><input type="checkbox" name="verify_tls" [checked]="value['verify_tls']">Check the HTTPS certificate</label>
        }
        <button extra type="button" (click)="modal.attempt('try', tryForm)">{{ modal.busy() === 'try' ? 'Testing…' : 'Test connection' }}</button>
      </nw-modal>
    }
    @if (removing(); as service) {
      <nw-confirm [heading]="'Remove ' + service.name + '?'" description="Netwatch stops using it and forgets its address and password." action="Remove"
        [run]="remove" (done)="saved()" (dismiss)="removing.set(null)" />
    }
    @if (keyAction() === 'create') {
      <nw-confirm [heading]="all()?.api?.state === 'off' ? 'Create a debug key?' : 'Replace the debug key?'" [danger]="false"
        [description]="all()?.api?.state === 'off' ? 'Anyone with the key can read devices, policies and recent activity.' : 'Anything using the current key stops working.'"
        [action]="all()?.api?.state === 'off' ? 'Create key' : 'Replace key'" [run]="createKey" (dismiss)="keyAction.set('')" />
    } @else if (keyAction() === 'revoke') {
      <nw-confirm heading="Revoke the debug key?" description="Anything using it stops working." action="Revoke key"
        [run]="revokeKey" (done)="saved()" (dismiss)="keyAction.set('')" />
    } @else if (keyAction()) {
      <nw-modal heading="Your debug key" description="Copy it now. It is not shown again. Send it in the X-API-Key header." action="Copy key"
        [run]="copyKey" (done)="saved('Key copied.')" (dismiss)="saved('')">
        <label>Key<input class="mono" readonly [value]="keyAction()"></label>
      </nw-modal>
    }`,
})
export class IntegrationsTab {
  private readonly api = inject(Api);
  private readonly toasts = inject(Toasts);
  readonly badges = { on: 'On', off: 'Off', error: 'Error' };
  readonly services: { id: 'unifi' | 'mqtt' | 'opnsense'; name: string; purpose: string }[] = [
    { id: 'unifi', name: 'UniFi', purpose: 'Sees devices and blocks them.' },
    { id: 'mqtt', name: 'MQTT', purpose: 'Sends events to Home Assistant.' },
    { id: 'opnsense', name: 'OPNsense', purpose: 'Finds wired devices and addresses.' },
  ];
  readonly all = signal<Integrations | null>(null);
  readonly error = signal('');
  readonly testing = signal('');
  readonly editing = signal<'unifi' | 'mqtt' | 'opnsense' | null>(null);
  readonly removing = signal<{ id: string; name: string } | null>(null);
  readonly keyAction = signal('');

  constructor() { void this.load(); }

  nameOf(id: string): string { return this.services.find(service => service.id === id)!.name; }

  async load(): Promise<void> {
    this.error.set('');
    try { this.all.set(await this.api.request<Integrations>('/api/ui/integrations')); }
    catch (error) { this.error.set(messageOf(error)); }
  }

  saved(message = 'Saved.'): void {
    this.editing.set(null);
    this.removing.set(null);
    this.keyAction.set('');
    if (message) this.toasts.show(message);
    void this.load();
  }

  private readonly body = (data: FormData) =>
    values(data, ['port', 'bootstrap_grace_seconds', 'poll_interval_seconds'], ['verify_tls']);
  readonly save = (data: FormData) => this.api.send('PUT', '/api/ui/integrations/' + this.editing(), this.body(data));
  readonly tryForm = async (data: FormData) =>
    (await this.api.send<{ message: string }>('POST', `/api/ui/integrations/${this.editing()}/test`, this.body(data))).message;
  readonly remove = () => this.api.send('DELETE', '/api/ui/integrations/' + this.removing()!.id);
  readonly createKey = async () => this.keyAction.set((await this.api.send<{ key: string }>('POST', '/api/ui/api-key')).key);
  readonly revokeKey = () => this.api.send('DELETE', '/api/ui/api-key');
  readonly copyKey = () => copy(this.keyAction());

  async test(service: { id: string; name: string }): Promise<void> {
    this.testing.set(service.id);
    try {
      const result = await this.api.send<{ message: string }>('POST', `/api/ui/integrations/${service.id}/test`);
      this.toasts.show(`${service.name}: ${result.message}`);
    } catch (error) {
      this.toasts.show(`${service.name}: ${messageOf(error)}`, true);
    } finally {
      this.testing.set('');
    }
  }
}

export async function copy(value: string): Promise<void> {
  // Browsers only offer the clipboard on HTTPS and localhost.
  if (!navigator.clipboard) throw new Error('This page is not on HTTPS, so the browser cannot copy. Select the text and copy it yourself.');
  await navigator.clipboard.writeText(value);
}

@Component({
  selector: 'nw-settings',
  imports: [Avatar, AvatarField, Confirm, Connections, DatePipe, IntegrationsTab, Modal, Row],
  template: `
    <div class="page-heading"><h1>Settings</h1></div>
    <nav class="tabbar" aria-label="Settings sections">
      @for (item of tabs(); track item.id) { <a [href]="'/settings/' + item.id" [attr.aria-current]="item.id === tab() ? 'page' : null">{{ item.label }}</a> }
    </nav>
    @switch (tab()) {
      @case ('protection') {
        <section class="panel section" aria-labelledby="protection"><h2 id="protection">Protection</h2>
          <nw-row heading="Enforcement" [badge]="session().enforcement ? 'On' : 'Off'" [tone]="session().enforcement ? 'good' : ''"
            [detail]="session().enforcement ? 'Netwatch blocks devices that break a policy.' : 'Netwatch records what it would block, and blocks nothing by itself.'">
            <button type="button" role="switch" class="switch" aria-label="Enforcement" [attr.aria-checked]="session().enforcement" (click)="open.set('enforcement')"></button>
          </nw-row>
          @if (session().enforcement && !session().policies) {
            <p class="message bad" role="status">Enforcement is on, but there are no policies. Unknown devices are not blocked until you add one.</p>
          }
          <nw-row heading="Policies" detail="What each network allows."><a class="button" href="/policies">Manage policies</a></nw-row>
        </section>
      }
      @case ('integrations') { <nw-integrations /> }
      @case ('appearance') {
        <section class="panel section" aria-labelledby="appearance"><h2 id="appearance">Appearance</h2>
          <nw-row heading="Theme" detail="Saved in this browser.">
            <div class="segments" role="radiogroup" aria-label="Theme">
              @for (item of themes; track item[0]) {
                <label><input type="radio" name="theme" [value]="item[0]" [checked]="theme() === item[0]" (change)="setTheme(item[0])">{{ item[1] }}</label>
              }
            </div>
          </nw-row>
        </section>
      }
      @case ('account') {
        <section class="panel section" aria-labelledby="account"><h2 id="account">Account</h2>
          <nw-row heading="Profile" [detail]="[user().display_name, user().username, user().email].filter(isText).join(' · ')">
            <nw-avatar [name]="user().display_name || user().username" [url]="user().avatar" />
            <button type="button" (click)="open.set('picture')">Change picture</button>
            <button type="button" aria-label="Edit profile" (click)="open.set('profile')">Edit</button></nw-row>
          <nw-row heading="Password" [detail]="user().has_password ? user().is_admin ? 'Changing it signs out your other devices and cancels your unused invites.' : 'Changing it signs out your other devices.' : advice()">
            @if (user().has_password) { <button type="button" aria-label="Change password" (click)="open.set('password')">Change</button> }</nw-row>
          @if (user().connections.length || session().providers.length) {
            <section class="sso" aria-labelledby="sso">
              <h3 id="sso">Single sign-on</h3>
              <p class="muted">Sign in with these instead of your password.@if (!user().has_password) { Connecting and disconnecting need a password first. }</p>
              @if (user().connections.length) {
                <nw-connections [connections]="user().connections" [buttons]="user().has_password" (disconnect)="disconnecting.set($event); open.set('disconnect')" />
              } @else { <p class="none">You have not connected any yet.</p> }
              @for (provider of others(); track provider.name) {
                <nw-row [heading]="provider.display_name">
                  @if (user().has_password) { <button type="button" [attr.aria-label]="'Connect ' + provider.display_name" (click)="connecting.set(provider); open.set('connect')">Connect</button> }</nw-row>
              }
            </section>
          }
          <nw-row heading="This device" [detail]="'Signed in until ' + (session().signed_in_until | date:'medium') + ', or ' + session().idle_hours + ' hours without use.'">
            <button type="button" (click)="signOut()">Sign out</button></nw-row>
        </section>
      }
      @case ('data') {
        <section class="panel section" aria-labelledby="data"><h2 id="data">Your data</h2>
          <nw-row heading="Delete account" [detail]="user().has_password ? 'Removes your profile, picture and sign-ins. Devices and policies stay.' : advice()">
            @if (user().has_password) { <button type="button" class="quiet destructive" (click)="open.set('delete')">Delete account</button> }</nw-row>
        </section>
      }
    }

    @switch (open()) {
      @case ('enforcement') {
        <nw-confirm [heading]="session().enforcement ? 'Turn off enforcement?' : 'Turn on enforcement?'" [danger]="!session().enforcement"
          [description]="session().enforcement ? 'Netwatch stops blocking by itself. Devices that are blocked now stay blocked.' : session().policies ? 'Netwatch will ask UniFi to block devices that break a policy. Check your policies first.' : 'There are no policies yet, so unknown devices are not blocked until you add one.'"
          [action]="session().enforcement ? 'Turn off' : 'Turn on'" [run]="toggleEnforcement" (done)="saved()" (dismiss)="open.set('')" />
      }
      @case ('profile') {
        <nw-modal heading="Edit profile" [run]="saveProfile" (done)="saved()" (dismiss)="open.set('')">
          <label>Name<input name="display_name" [value]="user().display_name" maxlength="128" autocomplete="name"></label>
          @if (user().has_password) {
            <label>Username<input name="username" [value]="user().username" required minlength="2" maxlength="64" autocomplete="username" autocapitalize="none"></label>
            <label>Email<input type="email" name="email" [value]="user().email" maxlength="255" autocomplete="email"></label>
          } @else {
            <input type="hidden" name="username" [value]="user().username">
            <input type="hidden" name="email" [value]="user().email">
          }
          @if (user().has_password) {
            <label>Current password<input type="password" name="current_password" autocomplete="current-password" aria-describedby="current-hint"></label>
            <small id="current-hint">Needed only to change your username or email.</small>
          } @else { <small>{{ advice() }}</small> }
        </nw-modal>
      }
      @case ('picture') {
        <nw-modal heading="Change picture" [run]="savePicture" (done)="saved()" (dismiss)="open.set('')">
          <nw-avatar-field [name]="user().display_name || user().username" [current]="user().avatar" />
        </nw-modal>
      }
      @case ('password') {
        <nw-modal heading="Change password" action="Change password" [run]="savePassword" (done)="saved('Password changed.')" (dismiss)="open.set('')">
          <input type="hidden" name="username" [value]="user().username" autocomplete="username">
          <label>Current password<input type="password" name="current_password" required autocomplete="current-password"></label>
          <label>New password<input type="password" name="new_password" required minlength="10" autocomplete="new-password" aria-describedby="new-hint"></label>
          <small id="new-hint">At least 10 characters.</small>
          <label>New password again<input type="password" name="again" required autocomplete="new-password"></label>
        </nw-modal>
      }
      @case ('connect') {
        <nw-confirm [heading]="'Connect ' + connecting()!.display_name + '?'" description="You sign in there once, and then come back here." action="Connect" [danger]="false" [run]="connect" (dismiss)="open.set('')">
          <label>Current password<input type="password" name="current_password" required autocomplete="current-password"></label>
        </nw-confirm>
      }
      @case ('disconnect') {
        <nw-confirm [heading]="'Disconnect ' + disconnecting()!.display_name + '?'" description="You will sign in with your password or another provider." action="Disconnect" [run]="disconnect" (done)="saved(disconnecting()!.display_name + ' is disconnected')" (dismiss)="open.set('')">
          <label>Current password<input type="password" name="current_password" required autocomplete="current-password"></label>
        </nw-confirm>
      }
      @case ('delete') {
        <nw-confirm heading="Delete your account?" description="This cannot be undone." action="Delete account" [run]="deleteAccount" (done)="leave()" (dismiss)="open.set('')">
          <label>Current password<input type="password" name="current_password" required autocomplete="current-password"></label>
        </nw-confirm>
      }
    }`,
})
export class Settings {
  private readonly api = inject(Api);
  private readonly toasts = inject(Toasts);
  readonly session = computed(() => this.api.session()!);
  readonly user = computed(() => this.session().user);
  /** For someone who only has single sign-on: nothing here could prove it is them. */
  readonly advice = computed(() => 'You have no password, so you can change only your name and picture. For anything else, ask '
    + (this.user().is_admin ? 'another' : 'an') + ' administrator to set one under Admin > Users. On the server, netwatch reset-password '
    + this.user().username + ' does the same.');
  readonly open = signal('');
  readonly connecting = signal<{ name: string; display_name: string } | null>(null);
  readonly disconnecting = signal<Connection | null>(null);
  /** On, and not connected yet. */
  readonly others = computed(() => this.session().providers.filter(provider =>
    !this.user().connections.some(mine => mine.name === provider.name)));
  readonly theme = theme;
  readonly setTheme = (value: Theme) => setTheme(value);
  readonly themes: [Theme, string][] = [['light', 'Light'], ['dark', 'Dark'], ['system', 'System']];
  readonly isText = Boolean;
  readonly tabs = computed(() => [
    { id: 'protection', label: 'Protection', admin: true },
    { id: 'integrations', label: 'Integrations', admin: true },
    { id: 'appearance', label: 'Appearance', admin: false },
    { id: 'account', label: 'Account', admin: false },
    { id: 'data', label: 'Your data', admin: false },
  ].filter(tab => !tab.admin || this.user().is_admin));
  readonly tab = signal(currentTab(this.tabs()));

  constructor() {
    const result = new URLSearchParams(location.search).get('sso');
    if (!result) return;
    history.replaceState(null, '', location.pathname);
    setTimeout(() => this.toasts.show(
      result === 'connected' ? 'Single sign-on connected.'
        : result === 'used' ? 'That sign-in already belongs to another account here.'
          : 'Single sign-on was not connected. Try again.', result !== 'connected'));
  }

  saved(message = 'Saved.'): void {
    this.open.set('');
    this.toasts.show(message);
    void this.api.refreshSession().catch(error => this.toasts.show(messageOf(error), true));
  }

  readonly toggleEnforcement = () =>
    this.api.send('PUT', '/api/ui/protection', { enforcement_enabled: !this.session().enforcement });
  private readonly picture = viewChild(AvatarField);
  readonly saveProfile = (data: FormData) => this.api.send('PUT', '/api/ui/account/profile', values(data));
  readonly savePicture = async (data: FormData) => {
    const picture = await this.picture()!.cropped();
    if (!picture && (data.get('picture') as File).size) throw new Error('This browser cannot open that picture. Choose a JPEG or PNG.');
    if (picture) await this.api.send('PUT', '/api/ui/account/avatar', picture);
    else if (data.has('remove_picture')) await this.api.send('DELETE', '/api/ui/account/avatar');
  };
  readonly savePassword = async (data: FormData) => {
    if (data.get('new_password') !== data.get('again')) throw new Error('The new passwords do not match.');
    await this.api.send('PUT', '/api/ui/account/password', values(data));
  };
  readonly connect = async (data: FormData) => {
    const { url } = await this.api.send<{ url: string }>('POST', '/api/ui/account/sso/' + this.connecting()!.name, values(data));
    this.open.set('');
    setTimeout(() => location.assign(url));
  };
  readonly disconnect = (data: FormData) => this.api.send('DELETE', '/api/ui/account/sso/' + this.disconnecting()!.name, values(data));
  readonly deleteAccount = (data: FormData) => this.api.send('DELETE', '/api/ui/account', values(data));

  async signOut(): Promise<void> {
    try { await this.api.send('POST', '/api/ui/sign-out'); this.leave(); }
    catch (error) { this.toasts.show(messageOf(error), true); }
  }

  leave(): void {
    this.open.set('');
    setTimeout(() => location.assign('/login'));
  }
}

/** The tab in the address, or the first one this person can see. */
export function currentTab(tabs: { id: string }[]): string {
  const [, section, id] = location.pathname.split('/');
  if (tabs.some(tab => tab.id === id)) return id;
  history.replaceState(null, '', `/${section}/${tabs[0].id}` + location.search);
  return tabs[0].id;
}
