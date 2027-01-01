import { Component, computed, inject, signal } from '@angular/core';
import { DatePipe, NgTemplateOutlet } from '@angular/common';
import { bootstrapApplication } from '@angular/platform-browser';
import { Admin } from './admin';
import { Api, messageOf } from './api';
import { Device, DeviceForm, KINDS, Mutation, Policy, PolicyForm, hasNetwork, nameOf } from './devices';
import { Icon, IconName } from './icon';
import { Settings } from './settings';
import { Shell } from './shell';
import { Confirm, Row, ToastList, Toasts, closeModals, modalIsOpen } from './ui';

interface Inventory {
  devices: Device[];
  policies: Policy[];
  owners: string[];
}

interface Sighting {
  id: number;
  mac: string;
  event: string;
  ssid: string;
  ip: string;
  ap_mac: string;
  rssi: number | null;
  observed_at: string;
}

interface Action {
  id: number;
  mac: string;
  name?: string;
  kind: string;
  result: string;
  ssid: string;
  reason: string;
  context: Record<string, unknown>;
  created_at: string;
}

interface ActivityPage {
  items: Sighting[] | Action[];
  next: string | null;
  kinds?: string[];
  networks?: string[];
}

interface Detail {
  device: Device;
  sightings: Sighting[];
  actions: Action[];
}

interface Verification {
  blocked: number;
  corrected: number;
  blocked_but_active: string[];
}

interface Confirmation {
  title: string;
  description: string;
  label: string;
  danger: boolean;
  run: () => Promise<unknown>;
}

@Component({
  selector: 'nw-app',
  imports: [Admin, Confirm, DatePipe, DeviceForm, Icon, NgTemplateOutlet, PolicyForm, Row, Settings, Shell, ToastList],
  templateUrl: './app.html',
})
class App {
  private readonly api = inject(Api);
  private readonly toasts = inject(Toasts);
  private loadController?: AbortController;
  private readonly path = location.pathname.replace(/\/$/, '') || '/';
  readonly page = ['/device', '/settings', '/admin'].find(page => this.path.startsWith(page + '/')) ?? this.path;
  readonly headings: Record<string, string> = {
    '/': 'Devices', '/networks': 'Networks', '/policies': 'Policies',
    '/history': 'Activity', '/mqtt': 'Activity', '/device': 'Device',
    '/settings': 'Settings', '/admin': 'Admin',
  };
  readonly filters = signal(new URLSearchParams(location.search));
  readonly inventory = signal<Inventory | null>(null);
  readonly detail = signal<Detail | null>(null);
  readonly sightings = signal<Sighting[]>([]);
  readonly actions = signal<Action[]>([]);
  readonly loading = signal(true);
  readonly busy = signal(false);
  readonly error = signal('');
  readonly authLink = this.api.authLink;
  readonly session = this.api.session;
  readonly notice = signal('');
  readonly mutationError = signal('');
  readonly confirm = signal<Confirmation | null>(null);
  readonly deviceForm = signal<'' | 'approve' | 'edit'>('');
  readonly isAdmin = computed(() => !!this.session()?.user.is_admin);
  readonly policyForm = signal<Policy | 'new' | null>(null);
  readonly kinds = KINDS;
  readonly tabs = [['overview', 'Overview'], ['access', 'Access'], ['activity', 'Activity']];
  readonly statusLabels: Record<string, string> = {
    known: 'Approved', unapproved: 'Needs review', flagged: 'Flagged', blocked: 'Blocked',
  };
  readonly devices = computed(() => this.inventory()?.devices ?? []);
  readonly names = computed(() => new Map(this.devices().map(device => [device.mac, this.deviceName(device)])));
  // The remembered filter narrows everything on the page, counts included.
  readonly scopedDevices = computed(() => {
    const remembered = this.param('remembered');
    if (!remembered) return this.devices();
    return this.devices().filter(d => d.remembered === (remembered === 'only'));
  });
  readonly stats = computed((): { label: string; count: number; field: string; value: string; icon: IconName; tone: string }[] => {
    const devices = this.scopedDevices();
    return [
      { label: 'Total devices', count: devices.length, field: '', value: '', icon: 'devices', tone: 'accent' },
      { label: 'Online now', count: devices.filter(d => d.is_online).length, field: 'online', value: 'online', icon: 'activity', tone: 'good' },
      { label: 'Needs review', count: devices.filter(d => d.status === 'unapproved').length, field: 'status', value: 'unapproved', icon: 'clock', tone: 'warning' },
      { label: 'Blocked', count: devices.filter(d => d.controller_blocked).length, field: 'status', value: 'blocked', icon: 'shield', tone: 'danger' },
    ];
  });
  readonly filteredDevices = computed(() => {
    const query = this.param('q').trim().toLowerCase();
    const status = this.param('status');
    const presence = this.param('online');
    const connection = this.param('conn');
    const owner = this.param('owner');
    return this.scopedDevices().filter(d =>
      (!query || [d.name, d.hostname, d.mac, d.last_ip, d.last_ssid, d.owner].some(v => v.toLowerCase().includes(query))) &&
      (!status || (status === 'blocked' ? d.controller_blocked : status === d.status)) &&
      (!presence || (presence === 'online') === d.is_online) &&
      (!connection || connection === d.connection_type) &&
      (!owner || (owner === '__none__' ? !d.owner : owner === d.owner))
    );
  });
  readonly visibleDevices = computed(() => this.filteredDevices().slice(0, this.pageLimit()));
  readonly pageLimit = signal(50);
  readonly filtersExpanded = signal(false);
  readonly activeFilterCount = computed(() =>
    ['status', 'online', 'conn', 'owner', 'remembered'].filter(key => this.param(key)).length
  );
  readonly networks = computed(() => {
    const devices = this.scopedDevices();
    return (this.inventory()?.policies ?? []).map(policy => ({
      policy,
      online: devices.filter(d => d.is_online && d.last_ssid === policy.ssid),
      offline: devices.filter(d => !d.is_online && d.status === 'known' && d.allowed_ssids?.includes(policy.ssid)),
    }));
  });
  readonly wired = computed(() => this.scopedDevices().filter(d => d.connection_type === 'wired'));
  // Online devices no card above would show: SSIDs without a policy, or not reported.
  readonly otherOnline = computed(() => {
    const ssids = new Set((this.inventory()?.policies ?? []).map(policy => policy.ssid));
    return this.scopedDevices().filter(d =>
      d.is_online && d.connection_type !== 'wired' && !ssids.has(d.last_ssid));
  });
  readonly mqttKinds = signal<string[]>([]);
  readonly mqttNetworks = signal<string[]>([]);
  /** Where the next page of sightings or events starts, or null after the last one. */
  readonly older = signal<string | null>(null);
  private searching?: ReturnType<typeof setTimeout>;

  constructor() {
    document.title = `${this.headings[this.page] || 'Netwatch'} · Netwatch`;
    let address = location.href;
    addEventListener('popstate', () => void (async () => {
      if (modalIsOpen()) {
        // Back while a form is open: stay put until the person decides.
        const wanted = location.href;
        history.pushState(null, '', address);
        if (!await closeModals()) return;
        history.replaceState(null, '', wanted);
      }
      address = location.href;
      const before = this.activityUrl();
      this.filters.set(new URLSearchParams(location.search));
      if (before !== this.activityUrl()) void this.load();
    })());
    addEventListener('pointerdown', () => address = location.href, true);
    addEventListener('keydown', () => address = location.href, true);
    void this.load();
  }

  param(key: string): string {
    return this.filters().get(key) ?? '';
  }

  setParam(key: string, value: string, replace = false): void {
    const params = new URLSearchParams(this.filters());
    if (value) params.set(key, value);
    else params.delete(key);
    const query = params.toString();
    const url = location.pathname + (query ? '?' + query : '');
    if (url === location.pathname + location.search) return;
    if (replace) history.replaceState(null, '', url);
    else history.pushState(null, '', url);
    this.filters.set(params);
    this.pageLimit.set(50);
    this.filterEvents(replace ? 250 : 0);
  }

  /** The server filters events, since the browser holds only some of them. */
  private filterEvents(wait = 0): void {
    if (this.page !== '/mqtt') return;
    clearTimeout(this.searching);
    this.searching = setTimeout(() => void this.load(), wait);
  }

  // Stat cards are views, not extra conditions: picking one replaces the other
  // filters. Only the remembered filter, which the counts reflect, carries over.
  showOnly(field: string, value: string): void {
    const params = new URLSearchParams();
    if (this.param('remembered')) params.set('remembered', this.param('remembered'));
    if (field && this.param(field) !== value) params.set(field, value);
    const query = params.toString();
    const url = location.pathname + (query ? '?' + query : '');
    if (url === location.pathname + location.search) return;
    history.pushState(null, '', url);
    this.filters.set(params);
    this.pageLimit.set(50);
  }

  clearFilters(): void {
    if (!location.search) return;
    history.pushState(null, '', location.pathname);
    this.filters.set(new URLSearchParams());
    this.pageLimit.set(50);
    this.filterEvents();
  }

  /** The address of the sightings or events that the filters ask for, or empty on other pages. */
  private activityUrl(before = ''): string {
    const names = { '/history': ['mac'], '/mqtt': ['q', 'event', 'network'] }[this.page];
    if (!names) return '';
    const query = new URLSearchParams(names.filter(name => this.param(name)).map(name => [name, this.param(name)]));
    if (before) query.set('before', before);
    return '/api/ui' + this.page + (query.size ? '?' + query : '');
  }

  async loadOlder(): Promise<void> {
    const from = this.older();
    if (!from || this.busy()) return;
    const wanted = this.activityUrl();
    this.busy.set(true);
    this.mutationError.set('');
    try {
      const page = await this.api.request<ActivityPage>(this.activityUrl(from));
      // The filters may have changed, or the list may have been loaded again.
      if (wanted !== this.activityUrl() || this.older() !== from) return;
      if (this.page === '/history') this.sightings.update(rows => [...rows, ...page.items as Sighting[]]);
      else this.actions.update(rows => [...rows, ...page.items as Action[]]);
      this.older.set(page.next);
    } catch (error) {
      this.mutationError.set(messageOf(error));
    } finally {
      this.busy.set(false);
    }
  }

  readonly deviceName = nameOf;
  readonly hasNetwork = hasNetwork;

  /** policy_violation -> Policy violation */
  words(value: string): string {
    const words = value.replaceAll('_', ' ');
    return words.charAt(0).toUpperCase() + words.slice(1);
  }

  deviceUrl(mac: string): string {
    const back = location.pathname + location.search;
    return '/device/' + encodeURIComponent(mac) + '?from=' + encodeURIComponent(back);
  }

  backUrl(): string {
    const back = this.param('from');
    const path = back.split('?')[0];
    return ['/', '/networks', '/history', '/mqtt'].includes(path) && !/[\\\r\n]/.test(back) ? back : '/';
  }

  async load(): Promise<void> {
    this.loadController?.abort();
    const controller = new AbortController();
    this.loadController = controller;
    const options = { signal: controller.signal };
    this.loading.set(true);
    this.error.set('');
    this.authLink.set('');
    try {
      if (this.page === '/settings' || this.page === '/admin') {
        await this.api.refreshSession(controller.signal);
        if (this.page === '/admin' && !this.session()?.user.is_admin) throw new Error('Only administrators can open Admin.');
        return;
      }
      const detail = this.page === '/device'
        ? this.api.request<Detail>('/api/ui/device/' + this.path.slice('/device/'.length), options)
        : null;
      const activity = this.activityUrl();
      const [inventory, device, rows] = await Promise.all([
        this.api.request<Inventory>('/api/ui/inventory', options), detail,
        activity ? this.api.request<ActivityPage>(activity, options) : null,
        this.api.refreshSession(controller.signal),
      ]);
      if (controller.signal.aborted) return;
      this.inventory.set(inventory);
      this.detail.set(device);
      if (activity) this.mutationError.set('');
      if (this.page === '/history') this.sightings.set(rows!.items as Sighting[]);
      if (this.page === '/mqtt') {
        this.actions.set(rows!.items as Action[]);
        this.mqttKinds.set(rows!.kinds ?? []);
        this.mqttNetworks.set(rows!.networks ?? []);
      }
      this.older.set(rows?.next ?? null);
      const linked = this.isAdmin() && this.page === '/policies' && inventory.policies.find(policy => policy.ssid === this.param('ssid'));
      if (linked) {
        this.setParam('ssid', '', true);
        this.policyForm.set(linked);
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        this.error.set(messageOf(error));
      }
    } finally {
      if (!controller.signal.aborted) {
        this.loading.set(false);
        this.showTab();
      }
    }
  }

  unremembered(devices: Device[]): Device[] {
    return devices.filter(device => !device.remembered);
  }

  async remember(devices: Device[], remembered: boolean): Promise<void> {
    if (!devices.length || this.busy()) return;
    this.busy.set(true);
    this.mutationError.set('');
    const macs = devices.map(device => device.mac);
    try {
      await this.api.send('POST', '/api/ui/remember', { macs, remembered });
      const changed = new Set(macs);
      const apply = (device: Device) => changed.has(device.mac) ? { ...device, remembered } : device;
      this.inventory.update(value => value && { ...value, devices: value.devices.map(apply) });
      this.detail.update(value => value && { ...value, device: apply(value.device) });
    } catch (error) {
      this.mutationError.set(messageOf(error));
    } finally {
      this.busy.set(false);
    }
  }

  async verify(): Promise<void> {
    if (this.busy()) return;
    this.busy.set(true);
    this.notice.set('');
    this.mutationError.set('');
    try {
      const result = await this.api.request<Verification>('/api/ui/verify', { method: 'POST' });
      await this.load();
      const active = result.blocked_but_active.map(mac => this.names().get(mac) || mac);
      this.notice.set(
        `UniFi reports ${result.blocked} blocked ${result.blocked === 1 ? 'device' : 'devices'}. ` +
        (result.corrected ? `Corrected ${result.corrected} out-of-date here.` : 'Netwatch already matched.') +
        (active.length ? ` Still connected despite the block: ${active.join(', ')}.` : ''));
    } catch (error) {
      this.mutationError.set(messageOf(error));
    } finally {
      this.busy.set(false);
    }
  }

  applyHistory(event: SubmitEvent): void {
    event.preventDefault();
    const form = new FormData(event.target as HTMLFormElement);
    this.setParam('mac', String(form.get('mac') || '').trim());
    void this.load();
  }

  deviceAction(action: string, ssid = ''): void {
    const device = this.detail()?.device;
    if (!device) return;
    const name = nameOf(device);
    const network = this.approvalNetworks(device).find(item => item.ssid === ssid)?.label ?? ssid;
    const data = new FormData();
    if (ssid) data.set('ssid', ssid);
    const [title, description, label] = ({
      block: [`Block ${name}?`, 'UniFi will block this device on all networks. Its approval will be kept.', 'Block device'],
      unblock: [`Unblock ${name}?`, 'Netwatch will restore access to its permitted networks and verify that UniFi cleared the global block.', 'Unblock device'],
      unapprove: [`Revoke approval of ${name}?`, 'This clears the owner, device type, and allowed networks. Netwatch will also request a block in UniFi.', 'Revoke approval'],
      'block-ssid': [`Remove ${name} from ${network}?`, 'Other networks keep their current access rules.', 'Remove access'],
      'allow-all-ssids': [`Allow ${name} on all networks?`, 'This approves the device, allows it on every listed network, and requests an unblock in UniFi.', 'Allow all networks'],
      'allow-ssid': [`Allow ${name} on ${network}?`, 'This approves the device, adds the network, and requests an unblock in UniFi.', 'Allow access'],
    } as Record<string, string[]>)[action];
    this.confirm.set({
      title, description, label,
      danger: ['block', 'unapprove', 'block-ssid'].includes(action),
      run: async () => this.deviceChanged((await this.api.send<Mutation>(
        'POST', '/devices/' + encodeURIComponent(device.mac) + '/' + action, data)).controller_ok),
    });
  }

  /** A change UniFi did not confirm stays on the page; the rest is a passing message. */
  deviceChanged(controllerOk: boolean | null): void {
    this.deviceForm.set('');
    this.confirm.set(null);
    this.mutationError.set(controllerOk === false
      ? 'UniFi did not confirm this change. Check the device status below before retrying.' : '');
    if (controllerOk === true) this.toasts.show('Device updated. UniFi verified the change.');
    if (controllerOk === null) this.toasts.show('Device updated in Netwatch.');
    void this.load();
  }

  policyChanged(message: string): void {
    this.policyForm.set(null);
    this.confirm.set(null);
    this.toasts.show(message);
    void this.load();
  }

  deletePolicy(policy: Policy): void {
    const name = policy.internal_name || policy.ssid;
    this.confirm.set({
      title: `Delete ${name}?`, label: 'Delete policy', danger: true,
      description: 'Netwatch stops checking this network. Devices keep their approvals, and devices that are blocked now stay blocked until you unblock them.',
      run: async () => {
        await this.api.send('DELETE', '/policies/' + encodeURIComponent(policy.ssid));
        this.policyChanged('Policy deleted.');
      },
    });
  }

  approvalNetworks(device: Device): { ssid: string; label: string }[] {
    const options = new Map((this.inventory()?.policies ?? []).map(policy =>
      [policy.ssid, policy.internal_name || policy.ssid]));
    for (const ssid of [...(device.allowed_ssids ?? []), ...(device.denied_ssids ?? []), device.last_ssid]) {
      if (ssid && !options.has(ssid)) options.set(ssid, ssid);
    }
    return [...options].map(([ssid, label]) => ({ ssid, label }));
  }

  policySummary(policy: Policy): string {
    return [policy.internal_name && policy.ssid, policy.vlan && 'VLAN ' + policy.vlan, policy.description].filter(Boolean).join(' · ');
  }

  /** On a phone the tabs scroll sideways, so bring the current one into view. */
  private showTab(): void {
    setTimeout(() => document.querySelector('.tabbar [aria-current]')?.scrollIntoView({ block: 'nearest', inline: 'center' }));
  }

  tabUrl(tab: string): string {
    const params = new URLSearchParams(this.filters());
    if (tab === 'overview') params.delete('tab');
    else params.set('tab', tab);
    return location.pathname + (params.size ? '?' + params : '');
  }

  openTab(event: MouseEvent, tab: string): void {
    if (event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    this.setParam('tab', tab === 'overview' ? '' : tab);
  }

  networkName(device: Device): string {
    return device.connection_type === 'wired' ? 'Wired' : device.last_ssid || 'Unknown network';
  }
}

bootstrapApplication(App).catch(error => console.error(error));
