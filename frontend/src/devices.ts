import { Component, computed, inject, input, output } from '@angular/core';
import { Api, text } from './api';
import { Modal } from './ui';

export interface Device {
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

export interface Policy {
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

/** null when no controller is configured, false when UniFi did not confirm. */
export interface Mutation { ok: boolean; controller_ok: boolean | null }

export const KINDS: Record<string, string> = {
  unknown: 'Unknown', personal: 'Personal', iot: 'IoT', camera: 'Camera', infrastructure: 'Infrastructure',
};

export const nameOf = (device: Device) => device.name || device.hostname || 'Unnamed device';
export const hasNetwork = (device: Device, ssid: string) =>
  (device.allowed_ssids ?? []).some(value => value.toLowerCase() === ssid.toLowerCase());

@Component({
  selector: 'nw-device-form',
  imports: [Modal],
  template: `
    <nw-modal [heading]="(approving() ? 'Approve ' : 'Edit ') + deviceName()" [action]="approving() ? 'Approve device' : 'Save'"
      [description]="approving() ? 'It can use the networks you choose, and UniFi is asked to unblock it.' : ''"
      [run]="save" (dismiss)="dismiss.emit()">
      <label>Name<input name="name" [value]="device().name" [required]="!approving()" maxlength="255"></label>
      <label>Owner<input name="owner" [value]="device().owner" list="owners" maxlength="128"></label>
      <datalist id="owners">@for (owner of owners(); track owner) { <option [value]="owner"></option> }</datalist>
      @if (approving()) {
        <label>Device type<select class="nw-select" name="kind">
          @for (item of kinds; track item[0]) { <option [value]="item[0]" [selected]="kind() === item[0]">{{ item[1] }}</option> }
        </select></label>
        @if (networks().length) {
          <fieldset class="choices"><legend>Allowed networks</legend>
            @for (network of networks(); track network.ssid) {
              <label class="check"><input type="checkbox" name="ssid" [value]="network.ssid" [disabled]="allowed(network.ssid)"
                [checked]="allowed(network.ssid) || device().last_ssid === network.ssid">{{ network.label }}{{ allowed(network.ssid) ? ' (already allowed)' : '' }}</label>
            }
          </fieldset>
        }
      }
    </nw-modal>`,
})
export class DeviceForm {
  private readonly api = inject(Api);
  readonly device = input.required<Device>();
  readonly owners = input<string[]>([]);
  readonly networks = input<{ ssid: string; label: string }[]>([]);
  readonly approving = input(false);
  readonly saved = output<boolean | null>();
  readonly dismiss = output<void>();
  readonly kinds = Object.entries(KINDS);
  readonly deviceName = computed(() => nameOf(this.device()));
  readonly kind = computed(() => this.device().kind === 'unknown' ? 'personal' : this.device().kind);
  readonly allowed = (ssid: string) => hasNetwork(this.device(), ssid);

  readonly save = async (data: FormData) => {
    const url = '/devices/' + encodeURIComponent(this.device().mac) + '/';
    let confirmed: boolean | null = true;
    const send = async (action: string) => {
      const result = await this.api.send<Mutation>('POST', url + action, data);
      if (confirmed) confirmed = result.controller_ok;
    };
    if (this.approving()) {
      await send('approve');
    } else {
      confirmed = null;
      if (text(data, 'name') !== this.device().name) confirmed = (await this.api.send<Mutation>('POST', url + 'rename', data)).controller_ok;
      if (text(data, 'owner') !== this.device().owner) await this.api.send('POST', url + 'owner', data);
    }
    this.saved.emit(confirmed);
  };
}

@Component({
  selector: 'nw-policy-form',
  imports: [Modal],
  template: `
    <nw-modal [heading]="policy() ? 'Edit ' + (policy()!.internal_name || policy()!.ssid) : 'Add policy'"
      [description]="policy() ? policy()!.ssid : 'Say who and what may use a Wi-Fi network.'"
      [action]="policy() ? 'Save' : 'Add policy'" [run]="save" (dismiss)="dismiss.emit()">
      @if (!policy()) {
        <label>Network name (SSID)<input name="ssid" required maxlength="64" aria-describedby="ssid-hint"></label>
        <small id="ssid-hint">Exactly as it appears in UniFi.</small>
      }
      <div class="form-grid">
        <label>Display name<input name="internal_name" [value]="policy()?.internal_name ?? ''" maxlength="64"></label>
        <label>VLAN<input type="number" name="vlan" min="1" max="4094" [value]="policy()?.vlan ?? ''"></label>
        <label>Allowed device types<input name="allow_kinds" [value]="policy()?.allow_kinds?.join(', ') ?? ''" aria-describedby="list-hint"></label>
        <label>Allowed owners<input name="allow_owners" [value]="policy()?.allow_owners?.join(', ') ?? ''" aria-describedby="list-hint"></label>
      </div>
      <small id="list-hint">Separate entries with commas. Device types: personal, iot, camera, infrastructure.</small>
      <label>Description<textarea name="description" rows="2" [value]="policy()?.description ?? ''"></textarea></label>
      <label class="check"><input type="checkbox" name="auto_block_unknown" [checked]="policy()?.auto_block_unknown">Automatically block unknown devices</label>
      <label class="check"><input type="checkbox" name="block_wrong_ssid" [checked]="policy()?.block_wrong_ssid">Block devices on the wrong network</label>
      @if (policy()) { <button extra type="button" class="quiet destructive" (click)="remove.emit()">Delete policy</button> }
    </nw-modal>`,
})
export class PolicyForm {
  private readonly api = inject(Api);
  readonly policy = input<Policy | null>(null);
  readonly saved = output<void>();
  readonly remove = output<void>();
  readonly dismiss = output<void>();

  readonly save = async (data: FormData) => {
    const ssid = this.policy()?.ssid ?? text(data, 'ssid');
    if (!this.policy()) data.set('create', 'true');
    if (!text(data, 'vlan')) data.delete('vlan');
    await this.api.send('POST', '/policies/' + encodeURIComponent(ssid), data);
    this.saved.emit();
  };
}
