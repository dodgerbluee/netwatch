import { Component, Injector, OnDestroy, afterNextRender, computed, inject, input, signal, viewChild } from '@angular/core';
import { DatePipe } from '@angular/common';
import { Api, Connection, messageOf } from './api';
import { Connections } from './connections';
import { Icon } from './icon';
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
  connections: Connection[];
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
  /** How many people sign in with it, and how many of them have nothing else. */
  connected: number;
  only_way_in: number;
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
    trusted_proxies: string;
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
      <small id="own-password-hint">Needed to {{ purpose() }}</small>
    } @else {
      <p class="message bad" role="status">You need your own password to {{ purpose() }}, and you have none. Ask another administrator to set one under Admin > Users. On the server, netwatch reset-password {{ user().username }} does the same.</p>
    }`,
})
export class OwnPassword {
  private readonly api = inject(Api);
  /** What it is for, such as "add a provider". */
  readonly purpose = input.required<string>();
  readonly user = computed(() => this.api.session()!.user);
}

const WORKS = 'It works';

/** What is in the form that an event came from. */
const typed = (event: Event) => new FormData((event.target as HTMLInputElement).form!);

@Component({
  selector: 'nw-users',
  imports: [Avatar, Confirm, Connections, DatePipe, Modal, OwnPassword, Row],
  template: `
    <section class="panel section" aria-labelledby="users">
      <div class="section-heading"><h2 id="users">Users</h2><div class="inline"><button type="button" (click)="proof.set(''); inviting.set('new')">Invite</button><button type="button" class="primary" (click)="proof.set(''); adding.set(true)">Add user</button></div></div>
      @if (people.error()) { <p class="message bad" role="alert">{{ people.error() }}</p><button type="button" (click)="people.load()">Retry</button> }
      @for (person of people.value(); track person.id) {
        <button type="button" class="user-row" (click)="proof.set(''); editing.set(person)">
          <nw-avatar [name]="nameOf(person)" [url]="person.avatar" />
          <span><strong><span class="sr-only">Edit </span>{{ nameOf(person) }}</strong>
            <small>{{ person.username }} · {{ person.last_login_at ? 'Last signed in ' + (person.last_login_at | date:'mediumDate') : 'Never signed in' }}</small></span>
          <span class="badges">
            @if (person.is_admin) { <span class="badge good">Instance admin</span> }
            @if (person.connections.length) { <span class="badge">SSO</span> }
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
          <nw-row [heading]="invite.note || 'Invite'" [badge]="invite.is_admin ? 'Instance admin' : ''" [detail]="'Made by ' + invite.created_by + '. Works once, until ' + (invite.expires_at | date:'medium')">
            <button type="button" class="quiet destructive" [attr.aria-label]="'Cancel invite ' + invite.note" (click)="cancelling.set(invite)">Cancel invite</button></nw-row>
        }
      </section>
    }
    @if (inviting() === 'new') {
      <nw-modal heading="Invite someone" description="You get a link to send them. They choose their own username and password." action="Create link"
        [run]="createInvite" (input)="check($event)" (dismiss)="inviting.set('')">
        <label>Who is it for? (optional)<input name="note" maxlength="128" autocomplete="off"></label>
        <label class="check"><input type="checkbox" name="is_admin">Instance admin</label>
        @if (proof(); as purpose) { <nw-own-password [purpose]="purpose" /> }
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
      <nw-modal #personForm [heading]="person ? 'Edit ' + nameOf(person) : 'Add user'" [action]="person ? 'Save' : 'Add user'" [run]="save" (input)="check($event)" (done)="saved()" (dismiss)="close()">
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
          @if (person.connections.length) {
            <section class="sso" aria-labelledby="person-sso">
              <h3 id="person-sso">Single sign-on</h3>
              <p class="muted">{{ person.has_password ? 'They can also sign in with their password' : passwordFirst }}</p>
              <nw-connections [connections]="person.connections" [blocked]="!person.has_password" (disconnect)="disconnecting.set({ person, from: $event })" />
            </section>
          }
        }
        @if (proof(); as purpose) { <nw-own-password [purpose]="purpose" /> }
        @if (person && !own) { <button extra type="button" class="quiet destructive" (click)="deleting.set(person)">Delete user</button> }
      </nw-modal>
    }
    @if (disconnecting(); as link) {
      <nw-confirm [heading]="'Disconnect ' + link.from.display_name + ' for ' + nameOf(link.person) + '?'"
        description="They are signed out and sign in with their password. They can connect again with that password. To keep someone out, disable the account instead."
        action="Disconnect" [run]="disconnect" (done)="disconnected(link)" (dismiss)="disconnecting.set(null)" />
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
    this.proof.set(data.has('is_admin') && !person?.is_admin ? 'make someone an admin'
      : person && data.get('password') ? "set someone's password" : '');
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
  readonly disconnecting = signal<{ person: Person; from: Connection } | null>(null);
  private readonly injector = inject(Injector);
  private readonly personForm = viewChild<Modal>('personForm');
  readonly nameOf = (person: Person) => person.display_name || person.username;

  readonly save = (data: FormData) => {
    const person = this.editing();
    const { username, email } = person ?? { username: '', email: '' };
    const body = { username, email, ...values(data, [], ['is_admin', 'is_disabled']) };
    return this.api.send(person ? 'PUT' : 'POST', '/api/ui/admin/users' + (person ? '/' + person.id : ''), body);
  };
  readonly remove = () => this.api.send('DELETE', '/api/ui/admin/users/' + this.deleting()!.id);

  readonly passwordFirst = "Set a password first, or they can't get in";
  readonly disconnect = () => this.api.send('DELETE', `/api/ui/admin/users/${this.disconnecting()!.person.id}/sso/${this.disconnecting()!.from.name}`);

  /** The form stays open, with what was typed in it. */
  disconnected({ person, from }: { person: Person; from: Connection }): void {
    this.disconnecting.set(null);
    this.editing.set({ ...person, connections: person.connections.filter(item => item.name !== from.name) });
    this.toasts.show(from.display_name + ' is disconnected');
    void this.people.load();
    // The button that had the focus is gone.
    afterNextRender(() => this.personForm()?.focusFirst(), { injector: this.injector });
  }

  close(): void {
    this.adding.set(false);
    this.editing.set(null);
    this.deleting.set(null);
    this.disconnecting.set(null);
  }

  saved(message = 'Saved.'): void {
    this.close();
    this.toasts.show(message);
    void this.people.load();
    void this.api.refreshSession().catch(() => {});
  }
}

/** Where the provider sends people back to, shown whole with a button to copy it. */
@Component({
  selector: 'nw-callback-address',
  imports: [Icon],
  host: { class: 'field callback' },
  template: `
    <strong>Callback address</strong>
    <code>{{ address() }}</code>
    <button type="button" class="primary" aria-label="Copy callback address" (click)="copy()">
      <nw-icon [name]="result() === 'copied' ? 'check' : 'copy'" />{{ result() === 'copied' ? 'Copied' : 'Copy' }}</button>
    <small role="status" [class]="result() === 'failed' ? 'bad' : 'sr-only'">{{
      result() === 'copied' ? 'Callback address copied' : result() === 'failed' ? 'Could not copy. Select the address and copy it yourself.' : '' }}</small>`,
})
export class CallbackAddress implements OnDestroy {
  readonly address = input.required<string>();
  readonly result = signal<'' | 'copied' | 'failed'>('');
  private timer?: ReturnType<typeof setTimeout>;

  async copy(): Promise<void> {
    clearTimeout(this.timer);
    try {
      await copy(this.address());
      this.result.set('copied');
      this.timer = setTimeout(() => this.result.set(''), 2000);
    } catch {
      this.result.set('failed');
    }
  }

  ngOnDestroy(): void { clearTimeout(this.timer); }
}

@Component({
  selector: 'nw-sign-in',
  imports: [CallbackAddress, Confirm, Modal, OwnPassword, Row],
  template: `
    @if (data.error()) { <p class="message bad" role="alert">{{ data.error() }}</p><button type="button" (click)="data.load()">Retry</button> }
    @if (data.value(); as data) {
      <section class="panel section" aria-labelledby="ways"><h2 id="ways">Ways to sign in</h2>
        <nw-row heading="Password" badge="On" tone="good" detail="Always available, so nobody is locked out when single sign-on is down." />
        <nw-row heading="Who can create accounts" [detail]="creators()" />
        <nw-row heading="Sessions" [detail]="'End after ' + data.sessions.session_lifetime_days + ' days, or ' + data.sessions.session_idle_hours + ' hours without use.'">
          <button type="button" aria-label="Edit sessions" (click)="sessions.set(true)">Edit</button></nw-row>
      </section>
      <section class="panel section" aria-labelledby="sso">
        <div class="section-heading"><h2 id="sso">Single sign-on</h2><button type="button" (click)="open(null)">Add provider</button></div>
        @for (provider of data.providers; track provider.id) {
          <nw-row [heading]="provider.display_name" [badge]="provider.needs_secret ? 'Error' : provider.enabled ? 'On' : 'Off'" [tone]="provider.needs_secret ? 'bad' : provider.enabled ? 'good' : ''"
            [detail]="provider.issuer_url + '\n' + about(provider)">
            <button type="button" [attr.aria-label]="'Test ' + provider.display_name" [disabled]="testing() !== null" (click)="test(provider)">{{ testing() === provider.id ? 'Testing…' : 'Test' }}</button>
            <button type="button" [attr.aria-label]="'Edit ' + provider.display_name" (click)="open(provider)">Edit</button>
            <button type="button" class="quiet destructive" [attr.aria-label]="'Remove ' + provider.display_name" (click)="askToRemove(provider)">Remove</button>
          </nw-row>
        } @empty { <p class="muted">Add an OpenID Connect provider, such as Authentik, Keycloak or Okta, so people can sign in with it.</p> }
        <nw-row heading="Callback address" [detail]="'Enter it at your provider: ' + data.callback_url"><button type="button" aria-label="Copy callback address" (click)="copy(data.callback_url)">Copy</button></nw-row>
      </section>
      @if (sessions()) {
        <nw-modal heading="Edit sessions" [run]="saveSessions" (done)="saved()" (dismiss)="close()">
          <label>Days before signing in again<input type="number" name="session_lifetime_days" [value]="data.sessions.session_lifetime_days" required min="1" max="7" aria-describedby="days-hint"></label>
          <small id="days-hint">At most 7.</small>
          <label>Hours without use before signing out<input type="number" name="session_idle_hours" [value]="data.sessions.session_idle_hours" required min="1" max="12" aria-describedby="idle-hint"></label>
          <small id="idle-hint">At most 12.</small>
          <label>Address people use<input type="url" name="external_url" [value]="data.sessions.external_url" placeholder="https://netwatch.example.com" aria-describedby="address-hint"></label>
          <small id="address-hint">Used for the callback address. Empty means the address in the browser.</small>
          <label>Trusted proxies<input name="trusted_proxies" [value]="data.sessions.trusted_proxies" maxlength="512" autocomplete="off" autocapitalize="none" placeholder="172.18.0.2" aria-describedby="proxies-hint"></label>
          <small id="proxies-hint">Addresses of your own reverse proxies, separated by commas. Netwatch believes them about who is signing in. Empty if you have none.</small>
          <label class="check"><input type="checkbox" name="cookie_secure" [checked]="data.sessions.cookie_secure">Only stay signed in over HTTPS</label>
          <label>Cookies from other sites<select class="nw-select" name="cookie_samesite">
            @for (item of sameSite; track item[0]) { <option [value]="item[0]" [selected]="data.sessions.cookie_samesite === item[0]">{{ item[1] }}</option> }
          </select></label>
        </nw-modal>
      }
    } @else if (!data.error()) { <p class="muted" role="status">Loading sign-in settings…</p> }
    @if (adding() || editing()) {
      @let provider = editing();
      <nw-modal #modal size="wide" [heading]="provider ? 'Edit ' + provider.display_name : 'Add provider'" description="A sign-in service that speaks OpenID Connect."
        [action]="provider ? 'Save provider' : 'Add provider'" testHint="Tries these settings without saving" [run]="save" (input)="check($event)" (done)="saved('Provider saved')" (dismiss)="close()">
        <div class="steps">
          <section class="step filled" aria-labelledby="step-1">
            <header><span class="step-number" aria-hidden="true">1</span><div><h3 id="step-1">Set up at your provider</h3>
              <p>{{ provider ? 'The app there needs this address' : 'Create an app there with this address' }}</p></div></header>
            <nw-callback-address [address]="data.value()?.callback_url ?? ''" />
            <div class="field"><label>Scopes<input name="scopes" [value]="provider?.scopes ?? 'openid,profile,email'" required autocomplete="off" aria-describedby="scopes-hint"></label>
              <small id="scopes-hint">Separated by commas</small></div>
          </section>
          <section class="step" aria-labelledby="step-2">
            <header><span class="step-number" aria-hidden="true">2</span><div><h3 id="step-2">Bring back from your provider</h3>
              <p>It shows these once the app exists</p></div></header>
            <div class="field"><label>Address<input type="url" name="issuer_url" [value]="provider?.issuer_url ?? ''" required maxlength="512" placeholder="https://auth.example.com/application/o/netwatch/" autocomplete="off" aria-describedby="issuer-hint"></label>
              <small id="issuer-hint">{{ provider ? 'The issuer URL. A new one needs the client secret again, and everyone connects again with their password.' : 'The issuer URL from your provider' }}</small></div>
            <div class="field"><label>Client ID<input name="client_id" [value]="provider?.client_id ?? ''" required maxlength="255" autocomplete="off"></label></div>
            <div class="field"><label>Client secret<input type="password" name="client_secret" [required]="!provider || provider.needs_secret" autocomplete="off" [attr.aria-describedby]="provider ? 'client-hint' : null"></label>
              @if (provider) { <small id="client-hint">{{ provider.needs_secret ? unreadable : 'Saved. Leave blank to keep it.' }}</small> }</div>
          </section>
        </div>
        <section class="step last" aria-labelledby="step-3">
          <header><span class="step-number" aria-hidden="true">3</span><h3 id="step-3">Finish here</h3></header>
          <div class="step-columns">
            <div class="field"><label>Name on the button<input name="display_name" [value]="provider?.display_name ?? ''" required maxlength="128" placeholder="Home login" autocomplete="off"></label></div>
            @if (proof() === 'client') { <div class="field"><nw-own-password [purpose]="purpose()" /></div> }
          </div>
          <div class="step-columns switches">
            <nw-row heading="Create accounts" detail="Anyone your provider lets in gets an account">
              <input type="checkbox" role="switch" class="switch" name="auto_register" aria-label="Create accounts" [checked]="provider?.auto_register"></nw-row>
            <nw-row heading="Make those people admins" detail="All accounts made this way">
              <input type="checkbox" role="switch" class="switch" name="default_admin" aria-label="Make those people admins" [checked]="provider?.default_admin"></nw-row>
            <nw-row heading="On" detail="Show it on the sign-in page">
              <input type="checkbox" role="switch" class="switch" name="enabled" aria-label="On" [checked]="provider?.enabled ?? true"></nw-row>
          </div>
          @if (proof() === 'switch') { <div class="field"><nw-own-password [purpose]="purpose()" /></div> }
        </section>
        <button extra type="button" [disabled]="!address()" (click)="modal.attempt('try', tryForm)">Test</button>
      </nw-modal>
    }
    @if (removing(); as provider) {
      <nw-confirm [heading]="'Remove ' + provider.display_name + '?'" [description]="losses(provider)"
        action="Remove provider" [run]="remove" (done)="saved(provider.display_name + ' was removed')" (dismiss)="close()" />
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
  readonly testing = signal<number | null>(null);
  readonly unreadable = "The saved one can't be read any more. Enter it again.";
  /** Providers that are on and give new people an account are set up below, one by one. */
  readonly creators = computed(() => {
    const open = (this.data.value()?.providers ?? []).filter(provider => provider.enabled && provider.auto_register).map(provider => provider.display_name);
    return 'Administrators, and people with an invite.' + (open.length ? ` Also anyone who can sign in with ${open.join(' or ')}.` : '');
  });
  readonly about = (provider: Provider) => provider.needs_secret ? "Its client secret can't be read any more. Press Edit and enter it again."
    : provider.auto_register ? 'New people get an account the first time they sign in' : 'New people need an account first';
  readonly sameSite = [['lax', 'Only when following a link (usual)'], ['strict', 'Never']];

  /** What removing it does to people, in the words every app uses. */
  losses({ connected, only_way_in }: Provider): string {
    const pause = 'To pause it, turn it off in Edit.';
    if (!connected) return 'Nobody is connected to it. ' + pause;
    return (connected === 1 ? '1 person is connected. Their connection is deleted' : connected + ' people are connected. Their connections are deleted')
      + ', and they sign in with their password or another provider. Their accounts stay. ' + pause
      + (only_way_in ? (only_way_in === 1 ? ' 1 of them has' : ` ${only_way_in} of them have`)
        + ' no other way to sign in. Set a password for them in Users first.' : '');
  }

  /** People may have connected since the page was opened, so count again first. */
  async askToRemove(provider: Provider): Promise<void> {
    await this.data.load();
    this.removing.set(this.data.value()?.providers.find(item => item.id === provider.id) ?? null);
  }

  close(): void {
    this.sessions.set(false);
    this.adding.set(false);
    this.editing.set(null);
    this.removing.set(null);
  }

  saved(message = 'Saved.'): void {
    this.close();
    this.toasts.show(message);
    void this.data.load();
    // Your own account lists the providers too.
    void this.api.refreshSession().catch(() => {});
  }

  /** What the open form says the address is. There is nothing to test without one. */
  readonly address = signal('');

  open(provider: Provider | null): void {
    this.address.set(provider?.issuer_url ?? '');
    this.proof.set(provider ? '' : 'client');
    this.purpose.set('add a provider');
    if (provider) this.editing.set(provider);
    else this.adding.set(true);
  }

  /** What in the open form lets someone new in, and so where it asks for a password. The server decides again. */
  readonly proof = signal<'' | 'client' | 'switch'>('');
  /** What the password is for. */
  readonly purpose = signal('');
  check(event: Event): void {
    const data = typed(event);
    const old = this.editing();
    const address = (value: unknown) => String(value).trim().replace(/\/+$/, '');
    this.address.set(String(data.get('issuer_url')).trim());
    const admins = data.has('default_admin');
    const client = !old || address(data.get('issuer_url')) !== address(old.issuer_url) || String(data.get('client_id')).trim() !== old.client_id
      || !!data.get('client_secret');
    const turnsOn = !!old && data.has('enabled') && !old.enabled;
    const switches = !!old && (turnsOn
      || admins !== old.default_admin || admins && data.has('auto_register') !== old.auto_register);
    this.purpose.set(!old ? 'add a provider' : client ? 'change where people sign in' : turnsOn ? 'turn a provider on' : 'change who becomes an admin');
    // Once asked it stays where it is, so a password already typed is not lost.
    this.proof.update(asked => !client && !switches ? '' : asked || (client ? 'client' : 'switch'));
  }

  readonly saveSessions = (data: FormData) => {
    const secure = data.has('cookie_secure');
    if (secure && !this.data.value()!.sessions.cookie_secure && !isSecureContext) {
      throw new Error('This page is not on HTTPS, so that would sign you out for good. Open Netwatch at its HTTPS address first.');
    }
    return this.api.send('PUT', '/api/ui/admin/sign-in', values(data, ['session_lifetime_days', 'session_idle_hours'], ['cookie_secure']));
  };
  readonly save = (data: FormData) => this.api.send(this.editing() ? 'PUT' : 'POST',
    '/api/ui/admin/providers' + (this.editing() ? '/' + this.editing()!.id : ''), values(data, [], ['enabled', 'auto_register', 'default_admin']));
  readonly remove = () => this.api.send('DELETE', '/api/ui/admin/providers/' + this.removing()!.id);
  readonly tryForm = (data: FormData) => this.ask({
    id: this.editing()?.id, issuer_url: data.get('issuer_url'), client_id: data.get('client_id'), client_secret: data.get('client_secret'),
  });

  /** What a test found. It throws what does not work. Only an id tests what is saved. */
  private async ask(settings: object): Promise<string> {
    const { works, reason } = await this.api.send<{ works: boolean | null; reason: string }>('POST', '/api/ui/admin/providers/test', settings);
    if (works === false) throw new Error(reason);
    return works ? WORKS : reason;
  }

  async test(provider: Provider): Promise<void> {
    this.testing.set(provider.id);
    try {
      const found = await this.ask({ id: provider.id });
      this.toasts.show(provider.display_name + (found === WORKS ? ' works' : ': ' + found));
    }
    catch (error) { this.toasts.show(`${provider.display_name}: ${messageOf(error)}`, true); }
    finally { this.testing.set(null); }
  }

  async copy(value: string): Promise<void> {
    try { await copy(value); this.toasts.show('Callback address copied'); }
    catch { this.toasts.show('Could not copy. Select the address and copy it yourself.', true); }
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
        } @empty { <li class="muted">{{ lines.value() ? nothing[level()] : 'Loading…' }}</li> }
      </ol>
    </section>`,
})
export class LogsTab implements OnDestroy {
  private readonly api = inject(Api);
  readonly level = signal<'debug' | 'warning' | 'error'>('debug');
  readonly nothing = {
    debug: 'Nothing since Netwatch started.',
    warning: 'No warnings or errors since Netwatch started.',
    error: 'No errors since Netwatch started.',
  };
  readonly paused = signal(false);
  readonly lines = new Loader(() => this.api.request<LogLine[]>('/api/ui/admin/logs?level=' + this.level()));
  private readonly timer = setInterval(() => { if (!this.paused() && !document.hidden) void this.lines.load(); }, 2000);

  show(level: 'debug' | 'warning' | 'error'): void {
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
        <nw-own-password purpose="replace everyone's accounts" />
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
