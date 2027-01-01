import { Component, computed, input } from '@angular/core';

/** Every icon of the app: how thick its lines are, and its shape in a box of 24 by 24. */
const ICONS = {
  devices: [1.7, 'M5 4h14a2 2 0 0 1 2 2v9a2 2 0 0 1 -2 2h-14a2 2 0 0 1 -2 -2v-9a2 2 0 0 1 2 -2ZM8 21h8m-4-4v4'],
  wifi: [1.8, 'M2 8a15 15 0 0 1 20 0M5 12a10 10 0 0 1 14 0m-11 4a6 6 0 0 1 8 0M11.2 20a0.8 0.8 0 1 0 1.6 0a0.8 0.8 0 1 0 -1.6 0'],
  shield: [1.7, 'M12 22s7-3 7-10V5l-7-3-7 3v7c0 7 7 10 7 10ZM9 12l2 2 4-4'],
  activity: [1.8, 'M2 12h4l3-7 5 14 3-7h5'],
  settings: [1.7, 'M4 6h16M4 12h16M4 18h16M6 6a2 2 0 1 0 4 0a2 2 0 1 0 -4 0M7.4 6a0.6 0.6 0 1 0 1.2 0a0.6 0.6 0 1 0 -1.2 0M13 12a2 2 0 1 0 4 0a2 2 0 1 0 -4 0M14.4 12a0.6 0.6 0 1 0 1.2 0a0.6 0.6 0 1 0 -1.2 0M8 18a2 2 0 1 0 4 0a2 2 0 1 0 -4 0M9.4 18a0.6 0.6 0 1 0 1.2 0a0.6 0.6 0 1 0 -1.2 0'],
  menu: [1.8, 'M4 6h16M4 12h16M4 18h16'],
  sun: [1.6, 'M8 12a4 4 0 1 0 8 0a4 4 0 1 0 -8 0M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1.5 1.5m11 11L19 19M5 19l1.5-1.5m11-11L19 5'],
  clock: [1.7, 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0 -18 0M12 7v5l3 2'],
  search: [1.7, 'M4 10.5a6.5 6.5 0 1 0 13 0a6.5 6.5 0 1 0 -13 0M16 16l4 4'],
  refresh: [1.7, 'M20 8a8 8 0 0 0-14-3L3 8m0-5v5h5m-4 8a8 8 0 0 0 14 3l3-3m0 5v-5h-5'],
  leave: [1.7, 'M10 4H5v16h5m5-12 4 4-4 4m4-4H9'],
  github: [2, 'M14.8 21.24v-3.68a3.22 3.22 0 0 0 -0.92 -2.484c3.036 -0.368 6.164 -1.472 6.164 -6.716a5.244 5.244 0 0 0 -1.38 -3.68c0.092 -0.368 0.644 -1.656 -0.184 -3.404 0 0 -1.196 -0.368 -3.864 1.38a13.432 13.432 0 0 0 -6.992 0C4.956 0.908 3.76 1.276 3.76 1.276 2.932 3.024 3.484 4.312 3.576 4.68a5.244 5.244 0 0 0 -1.38 3.68c0 5.244 3.128 6.348 6.164 6.716A3.22 3.22 0 0 0 7.44 17.56v3.68m0 -2.76c-2.76 0.828 -3.68 -1.38 -4.6 -1.84'],
  tag: [2, 'M20 13 13 20a2 2 0 0 1-2.8 0L3 12.8V4a1 1 0 0 1 1-1h8.8L20 10.2a2 2 0 0 1 0 2.8ZM7.5 7.5h.01'],
  copy: [2, 'M10 8h10a2 2 0 0 1 2 2v10a2 2 0 0 1 -2 2h-10a2 2 0 0 1 -2 -2v-10a2 2 0 0 1 2 -2ZM4 16a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h10a2 2 0 0 1 2 2'],
  check: [2, 'M20 6 9 17l-5-5'],
} satisfies Record<string, [number, string]>;

export type IconName = keyof typeof ICONS;

/** Decoration next to a label, so screen readers skip it. */
@Component({
  selector: 'nw-icon',
  template: `<svg class="icon" [class]="name()" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-linecap="round"
    stroke-linejoin="round" aria-hidden="true" focusable="false" [attr.stroke-width]="icon()[0]"><path [attr.d]="icon()[1]" /></svg>`,
})
export class Icon {
  readonly name = input.required<IconName>();
  protected readonly icon = computed(() => ICONS[this.name()]);
}
