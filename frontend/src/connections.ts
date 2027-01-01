import { Component, input, output } from '@angular/core';
import { DatePipe } from '@angular/common';
import { Connection } from './api';

/** The providers someone can sign in with. On phones each row stacks, with the column names as labels. */
@Component({
  selector: 'nw-connections',
  imports: [DatePipe],
  // The roles keep it a table for screen readers when the styles make blocks of it.
  template: `
    <table role="table" class="connections" aria-label="Connected providers">
      <thead role="rowgroup"><tr role="row">
        <th role="columnheader" scope="col">Provider</th><th role="columnheader" scope="col">Connected</th><th role="columnheader" scope="col">Last used</th>
        @if (buttons()) { <th role="columnheader" scope="col"><span class="sr-only">Disconnect</span></th> }
      </tr></thead>
      <tbody role="rowgroup">
        @for (item of connections(); track item.name) {
          <tr role="row">
            <td role="cell" data-label="Provider"><span><strong>{{ item.display_name }}</strong>@if (!item.enabled) { <span class="badge">Off</span> }</span></td>
            <td role="cell" data-label="Connected">{{ item.connected_at ? (item.connected_at | date:'mediumDate') : 'Before this was recorded' }}</td>
            <td role="cell" data-label="Last used">{{ item.last_used_at ? (item.last_used_at | date:'mediumDate') : 'Not yet' }}</td>
            @if (buttons()) {
              <td role="cell"><button type="button" [attr.aria-label]="'Disconnect ' + item.display_name" [disabled]="blocked()" (click)="disconnect.emit(item)">Disconnect</button></td>
            }
          </tr>
        }
      </tbody>
    </table>`,
})
export class Connections {
  readonly connections = input.required<Connection[]>();
  /** Off where nothing here could prove who is asking. */
  readonly buttons = input(true);
  readonly blocked = input(false);
  readonly disconnect = output<Connection>();
}
