import { Component, CUSTOM_ELEMENTS_SCHEMA, computed, signal } from '@angular/core';
import { DatePipe, NgTemplateOutlet, TitleCasePipe } from '@angular/common';
import { bootstrapApplication } from '@angular/platform-browser';

interface Device {
  mac: string;
  name: string;
  hostname: string;
  oui: string;
  owner: string;
  kind: string;
  status: string;
  controller_blocked: boolean;
  remembered: boolean;
  is_online: boolean;
  connection_type: string;
  last_ssid: string;
  last_ip: string;
  last_ap_mac: string;
  first_seen_at: string;
  last_seen_at: string | null;
  allowed_ssids: string[];
  denied_ssids: string[];
  notes: string;
}

interface Policy {
  id: number;
  ssid: string;
  internal_name: string;
  vlan: number | null;
  allow_kinds: string[];
  allow_owners: string[];
  auto_block_unknown: boolean;
  block_wrong_ssid: boolean;
  description: string;
}

interface Inventory {
  devices: Device[];
  policies: Policy[];
  owners: string[];
  enforcement: boolean;
  user: string;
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

interface Detail {
  device: Device;
  sightings: Sighting[];
  actions: Action[];
}

interface Mutation {
  ok: boolean;
  controller_ok: boolean | null;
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
  run: () => void;
}

@Component({
  selector: 'nw-app',
  imports: [DatePipe, NgTemplateOutlet, TitleCasePipe],
  schemas: [CUSTOM_ELEMENTS_SCHEMA],
  templateUrl: './app.html',
})
class App {
  private loadController?: AbortController;
  private readonly path = location.pathname.replace(/\/$/, '') || '/';
  readonly page = this.path.startsWith('/device/') ? '/device' : this.path;
  readonly headings: Record<string, string> = {
    '/': 'Devices', '/networks': 'Networks', '/policies': 'Policies',
    '/history': 'Activity', '/mqtt': 'Activity', '/device': 'Device',
  };
  readonly filters = signal(new URLSearchParams(location.search));
  readonly inventory = signal<Inventory | null>(null);
  readonly detail = signal<Detail | null>(null);
  readonly sightings = signal<Sighting[]>([]);
  readonly actions = signal<Action[]>([]);
  readonly loading = signal(true);
  readonly busy = signal(false);
  readonly error = signal('');
  readonly authLink = signal('');
  readonly notice = signal('');
  readonly mutationError = signal('');
  readonly confirm = signal<Confirmation | null>(null);
  readonly kinds = ['unknown', 'personal', 'iot', 'camera', 'infrastructure'];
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
  readonly stats = computed(() => {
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
  readonly mqttKinds = computed(() => [...new Set(this.actions().map(a => a.kind))].sort());
  readonly mqttNetworks = computed(() => [...new Set(this.actions().map(a => a.ssid).filter(Boolean))].sort());
  readonly filteredActions = computed(() => {
    const search = this.param('q').trim().toLowerCase();
    return this.actions().filter(a =>
      (!search || [this.names().get(a.mac), a.name, a.mac].some(value => value?.toLowerCase().includes(search))) &&
      (!this.param('event') || a.kind === this.param('event')) &&
      (!this.param('network') || a.ssid === this.param('network'))
    );
  });

  constructor() {
    document.title = `${this.headings[this.page] || 'Netwatch'} · Netwatch`;
    addEventListener('popstate', () => {
      const oldMac = this.param('mac');
      this.filters.set(new URLSearchParams(location.search));
      if (this.page === '/history' && oldMac !== this.param('mac')) void this.load();
    });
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
  }

  deviceName(device: Device): string {
    return device.name || device.hostname || 'Unnamed device';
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

  async request<T>(url: string, options?: RequestInit): Promise<T> {
    const response = await fetch(url, { ...options, headers: { ...options?.headers, Accept: 'application/json' } });
    const isJson = response.headers.get('content-type')?.includes('application/json');
    options?.signal?.throwIfAborted();
    if (response.status === 401 || response.redirected) {
      const payload = isJson ? await response.json() : null;
      options?.signal?.throwIfAborted();
      if (payload?.error === 'setup required' || new URL(response.url).pathname === '/setup') {
        this.authLink.set('/setup');
        throw new Error('Create an administrator account to get started.');
      }
      this.authLink.set('/login?next=' + encodeURIComponent(location.pathname + location.search));
      throw new Error('Your session has ended. Sign in to continue.');
    }
    if (!response.ok) {
      const payload = isJson ? await response.json() : null;
      throw new Error(typeof payload?.detail === 'string' ? payload.detail : 'The request failed. Please try again.');
    }
    if (!isJson) throw new Error('The server returned an unexpected response.');
    return response.json();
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
      const detail = this.page === '/device'
        ? this.request<Detail>('/api/ui/device/' + this.path.slice('/device/'.length), options)
        : null;
      const query = this.param('mac') ? '?mac=' + encodeURIComponent(this.param('mac')) : '';
      const sightings = this.page === '/history'
        ? this.request<Sighting[]>('/api/ui/history' + query, options) : [];
      const actions = this.page === '/mqtt' ? this.request<Action[]>('/api/ui/mqtt', options) : [];
      const [inventory, device, history, events] = await Promise.all([
        this.request<Inventory>('/api/ui/inventory', options), detail, sightings, actions,
      ]);
      if (controller.signal.aborted) return;
      this.inventory.set(inventory);
      this.detail.set(device);
      this.sightings.set(history);
      this.actions.set(events);
    } catch (error) {
      if (!controller.signal.aborted) {
        this.error.set(error instanceof Error ? error.message : 'Unable to load this view.');
      }
    } finally {
      if (!controller.signal.aborted) this.loading.set(false);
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
      await this.request('/api/ui/remember', {
        method: 'POST', headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ macs, remembered }),
      });
      const changed = new Set(macs);
      const apply = (device: Device) => changed.has(device.mac) ? { ...device, remembered } : device;
      this.inventory.update(value => value && { ...value, devices: value.devices.map(apply) });
      this.detail.update(value => value && { ...value, device: apply(value.device) });
    } catch (error) {
      this.mutationError.set(error instanceof Error ? error.message : 'Unable to update devices.');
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
      const result = await this.request<Verification>('/api/ui/verify', { method: 'POST' });
      await this.load();
      const active = result.blocked_but_active.map(mac => this.names().get(mac) || mac);
      this.notice.set(
        `UniFi reports ${result.blocked} blocked ${result.blocked === 1 ? 'device' : 'devices'}. ` +
        (result.corrected ? `Corrected ${result.corrected} out-of-date here.` : 'Netwatch already matched.') +
        (active.length ? ` Still connected despite the block: ${active.join(', ')}.` : ''));
    } catch (error) {
      this.mutationError.set(error instanceof Error ? error.message : 'Unable to verify with UniFi.');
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

  submitDevice(event: SubmitEvent, action: string): void {
    event.preventDefault();
    const data = new FormData(event.target as HTMLFormElement);
    void this.mutateDevice(action, data);
  }

  deviceAction(dialog: HTMLDialogElement, action: string, ssid = ''): void {
    const device = this.detail()?.device;
    if (!device) return;
    const data = new FormData();
    if (ssid) data.set('ssid', ssid);
    const run = () => void this.mutateDevice(action, data);
    const confirmations: Record<string, [string, string, string]> = {
      block: ['Block device?', 'UniFi will block this device on all networks. Its approval will be kept.', 'Block device'],
      unblock: ['Unblock device?', 'Netwatch will restore access to its permitted networks and verify that UniFi cleared the global block.', 'Unblock device'],
      unapprove: ['Revoke approval?', 'This clears the owner, device type, and allowed networks. Netwatch will also request a block in UniFi.', 'Revoke approval'],
      'block-ssid': ['Remove network access?', `This denies access to ${ssid}. Other networks keep their current access rules.`, 'Remove access'],
      'allow-all-ssids': ['Allow all networks?', 'This approves the device, allows it on every listed network, and requests an unblock in UniFi.', 'Allow all networks'],
      'allow-ssid': ['Allow network access?', `This approves the device, adds ${ssid} to its allowed networks, and requests an unblock in UniFi.`, 'Allow access'],
    };
    const message = confirmations[action];
    if (!message) {
      run();
      return;
    }
    this.confirm.set({ title: message[0], description: message[1], label: message[2], run });
    requestAnimationFrame(() => {
      dialog.showModal();
      dialog.querySelector('button')?.focus();
    });
  }

  async mutateDevice(action: string, data: FormData): Promise<void> {
    const device = this.detail()?.device;
    if (!device || this.busy()) return;
    this.busy.set(true);
    this.notice.set('');
    this.mutationError.set('');
    try {
      const response = await this.request<Mutation>('/devices/' + encodeURIComponent(device.mac) + '/' + action, { method: 'POST', body: data });
      this.notice.set(response.controller_ok === false
        ? 'UniFi did not confirm this change. Check the device status below before retrying.'
        : response.controller_ok === true ? 'Device updated. UniFi verified the change.'
          : action === 'owner' || action === 'rename' ? 'Device updated.'
            : 'Device updated in Netwatch. No UniFi controller is configured.');
      await this.load();
    } catch (error) {
      this.mutationError.set(error instanceof Error ? error.message : 'Unable to update device.');
    } finally {
      this.busy.set(false);
    }
  }

  async savePolicy(event: SubmitEvent, ssid: string, feedback: HTMLElement): Promise<void> {
    event.preventDefault();
    if (this.busy()) return;
    this.busy.set(true);
    feedback.textContent = 'Saving…';
    try {
      await this.request('/policies/' + encodeURIComponent(ssid), {
        method: 'POST', body: new FormData(event.target as HTMLFormElement),
      });
      feedback.textContent = 'Policy saved.';
      try {
        this.inventory.set(await this.request<Inventory>('/api/ui/inventory'));
      } catch {
        feedback.textContent = 'Policy saved. Refresh the page to see the updated policy.';
      }
    } catch (error) {
      feedback.textContent = error instanceof Error ? error.message : 'Unable to save policy.';
    } finally {
      this.busy.set(false);
    }
  }

  approvalNetworks(device: Device): { ssid: string; label: string }[] {
    const options = new Map((this.inventory()?.policies ?? []).map(policy =>
      [policy.ssid, policy.internal_name || policy.ssid]));
    for (const ssid of [...(device.allowed_ssids ?? []), ...(device.denied_ssids ?? []), device.last_ssid]) {
      if (ssid && !options.has(ssid)) options.set(ssid, ssid);
    }
    return [...options].map(([ssid, label]) => ({ ssid, label }));
  }

  hasNetwork(device: Device, ssid: string): boolean {
    return (device.allowed_ssids ?? []).some(value => value.toLowerCase() === ssid.toLowerCase());
  }

  networkName(device: Device): string {
    return device.connection_type === 'wired' ? 'Wired' : device.last_ssid || 'Unknown network';
  }
}

bootstrapApplication(App).catch(error => console.error(error));
