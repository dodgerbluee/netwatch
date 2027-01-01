import {
  AfterViewInit, Component, ElementRef, Injectable, OnDestroy, inject, input, output, signal, viewChild,
} from '@angular/core';
import { messageOf } from './api';

/** What a test answers when all is well. A form shows it as a badge. */
export const WORKS = 'It works';

@Injectable({ providedIn: 'root' })
export class Toasts {
  readonly items = signal<{ id: number; text: string; bad: boolean }[]>([]);
  changed = () => {};
  private next = 0;

  show(text: string, bad = false): void {
    const id = this.next++;
    this.items.update(items => [...items, { id, text, bad }]);
    this.changed();
    setTimeout(() => this.dismiss(id), 6000);
  }

  dismiss(id: number): void {
    this.items.update(items => items.filter(item => item.id !== id));
  }
}

@Component({
  selector: 'nw-toasts',
  template: `
    <div #list class="toasts" popover="manual">
      @for (role of ['status', 'alert']; track role) {
        <div [attr.role]="role">@for (item of toasts.items(); track item.id) { @if (item.bad === (role === 'alert')) {
          <p class="toast" [class.bad]="item.bad"><span>{{ item.text }}</span>
            <button type="button" class="icon-button" aria-label="Dismiss message" (click)="toasts.dismiss(item.id)">×</button></p>
        } }</div>
      }
    </div>`,
})
export class ToastList implements AfterViewInit {
  readonly toasts = inject(Toasts);
  private readonly list = viewChild.required<ElementRef<HTMLElement>>('list');

  ngAfterViewInit(): void {
    // A popover opened last sits above any open dialog.
    this.toasts.changed = () => {
      const list = this.list().nativeElement;
      if (list.matches(':popover-open')) list.hidePopover();
      list.showPopover();
    };
  }
}

// Remember what opened a dialog. Safari does not focus buttons on click, so clicks count too.
let opener: HTMLElement | undefined;
const rememberOpener = (event: Event) => {
  const control = (event.target as Element | null)?.closest?.<HTMLElement>('button, a, input, select, textarea, summary');
  if (control) opener = control;
};
document.addEventListener('focusin', rememberOpener, true);
document.addEventListener('click', rememberOpener, true);

const openModals: Modal[] = [];

/** Close every dialog before the page changes. False when someone wants to keep editing. */
export async function closeModals(): Promise<boolean> {
  for (const modal of [...openModals].reverse()) {
    if (!await modal.mayClose()) return false;
    modal.dismiss.emit();
  }
  return true;
}

export const modalIsOpen = () => openModals.length > 0;

@Component({
  selector: 'nw-modal',
  host: { '(window:beforeunload)': 'unload($event)' },
  template: `
    <dialog #dialog [class]="'modal ' + size()" [attr.aria-label]="heading()" (cancel)="cancelled($event)"
      (close)="closedByBrowser($event)" (keydown.escape)="escape($event)" (pointerdown)="pressed = $event.target" (click)="backdrop($event)">
      <form #form (submit)="submit($event)" (input)="tested.set(null)">
        <header class="modal-heading">
          <div><h2>{{ heading() }}</h2>@if (description()) { <p>{{ description() }}</p> }</div>
          <button class="icon-button" type="button" aria-label="Close dialog" [disabled]="busy()" (click)="requestClose()">×</button>
        </header>
        <div class="modal-body"><fieldset #body [disabled]="busy()"><ng-content /></fieldset></div>
        <footer class="modal-actions">
          @if (error()) { <p class="message bad" role="alert">{{ error() }}</p> }
          @if (note()) { <p class="message good" role="status">{{ note() }}</p> }
          <div [class]="testHint() ? 'trial' : 'extra'">
            <fieldset class="extra" [disabled]="busy()"><ng-content select="[extra]" /></fieldset>
            @if (testHint()) { <span role="status" [class.bad]="tested()?.bad">@if (busy() !== 'try' && tested()?.text === WORKS) {<span class="badge good">{{ WORKS }}</span>} @else {{{ busy() === 'try' ? 'Testing…' : tested()?.text || testHint() }}}</span> }
          </div>
          <button type="button" [disabled]="busy()" (click)="requestClose()">Cancel</button>
          <button [class]="danger() ? 'danger' : 'primary'" [disabled]="busy()">{{ busy() === 'run' ? busyAction() : action() }}</button>
        </footer>
      </form>
    </dialog>
    <dialog #discard class="modal compact" aria-label="Discard changes?" (cancel)="$event.preventDefault(); reply(false)"
      (close)="questionClosed()" (keydown.escape)="$event.preventDefault(); reply(false)">
      <header class="modal-heading"><div><h2>Discard changes?</h2><p>What you entered has not been saved.</p></div></header>
      <footer class="modal-actions">
        <button type="button" (click)="reply(false)">Keep editing</button>
        <button type="button" class="danger" (click)="reply(true)">Discard changes</button>
      </footer>
    </dialog>`,
})
export class Modal implements AfterViewInit, OnDestroy {
  readonly heading = input.required<string>();
  readonly description = input('');
  readonly size = input<'compact' | 'regular' | 'wide'>('regular');
  readonly action = input('Save');
  readonly busyAction = input('Saving…');
  readonly danger = input(false);
  protected readonly WORKS = WORKS;
  /** Stands beside the extra button, a test. Its result then shows there instead of above the buttons. */
  readonly testHint = input('');
  /** Saves the form. What it throws is shown above the buttons and nothing typed is lost. */
  readonly run = input.required<(data: FormData) => Promise<unknown>>();
  readonly done = output<void>();
  readonly dismiss = output<void>();
  readonly busy = signal<'' | 'run' | 'try'>('');
  readonly error = signal('');
  readonly note = signal('');
  readonly tested = signal<{ text: string; bad: boolean } | null>(null);
  pressed: EventTarget | null = null;

  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');
  private readonly discard = viewChild.required<ElementRef<HTMLDialogElement>>('discard');
  private readonly form = viewChild.required<ElementRef<HTMLFormElement>>('form');
  private readonly body = viewChild.required<ElementRef<HTMLElement>>('body');
  private readonly opener = opener;
  private initial = '';
  private answer?: (discard: boolean) => void;
  private alive = true;

  ngAfterViewInit(): void {
    openModals.push(this);
    this.dialog().nativeElement.showModal();
    this.focusFirst();
    this.initial = this.contents();
  }

  focusFirst(): void {
    const field = this.body().nativeElement.querySelector<HTMLElement>('input:not([readonly], [type=hidden]), select, textarea');
    (field ?? this.form().nativeElement.querySelector<HTMLElement>('footer > button'))?.focus({ preventScroll: true });
  }

  ngOnDestroy(): void {
    this.alive = false;
    openModals.splice(openModals.indexOf(this), 1);
    this.answer?.(false);
    this.discard().nativeElement.close();
    this.dialog().nativeElement.close();
    this.returnFocus();
  }

  submit(event: Event): void {
    event.preventDefault();
    void this.attempt('run');
  }

  /** Runs the save, or something else with what is typed, such as a connection test. */
  async attempt(kind: 'run' | 'try', job: (data: FormData) => Promise<unknown> = this.run()): Promise<void> {
    if (this.busy()) return;
    const data = new FormData(this.form().nativeElement);
    // Disabling the fields drops focus, so put it back when they return.
    const focused = document.activeElement as HTMLElement | null;
    this.busy.set(kind);
    this.error.set('');
    this.note.set('');
    this.tested.set(null);
    const beside = kind === 'try' && !!this.testHint();
    try {
      const result = await job(data);
      if (this.alive && kind === 'run') this.done.emit();
      else if (beside) this.tested.set({ text: String(result ?? ''), bad: false });
      else if (this.alive) this.note.set(String(result ?? ''));
    } catch (error) {
      if (beside) this.tested.set({ text: messageOf(error), bad: true });
      else this.error.set(messageOf(error));
    } finally {
      this.busy.set('');
      setTimeout(() => { if (this.alive && focused?.isConnected && !this.dialog().nativeElement.contains(document.activeElement)) focused.focus(); });
    }
  }

  private contents(): string {
    return JSON.stringify([...new FormData(this.form().nativeElement)].map(([name, value]) =>
      [name, value instanceof File ? value.name + value.size : value]));
  }

  private get dirty(): boolean { return !this.busy() && this.contents() !== this.initial; }

  mayClose(): Promise<boolean> {
    if (this.busy()) return Promise.resolve(false);
    if (!this.dirty) return Promise.resolve(true);
    this.answer?.(false);
    const answer = new Promise<boolean>(resolve => this.answer = resolve);
    const discard = this.discard().nativeElement;
    if (!discard.open) discard.showModal();
    return answer;
  }

  /** The one way out for Close, Cancel, Escape and the backdrop. */
  async requestClose(): Promise<void> {
    if (await this.mayClose() && this.alive) this.dismiss.emit();
  }

  reply(discard: boolean): void {
    const answer = this.answer;
    this.answer = undefined;
    if (this.discard().nativeElement.open) this.discard().nativeElement.close();
    answer?.(discard);
  }

  // This event arrives late, so the question may already be open again for a new attempt.
  questionClosed(): void {
    if (!this.discard().nativeElement.open) this.reply(false);
  }

  cancelled(event: Event): void {
    // A file picker inside the form also sends "cancel".
    if (event.target !== this.dialog().nativeElement) return;
    event.preventDefault();
    void this.requestClose();
  }

  escape(event: Event): void {
    if ((event as KeyboardEvent).isComposing) return;
    const select = (event.target as Element).closest('select');
    if (select && CSS.supports('selector(:open)') && select.matches(':open')) return;
    event.preventDefault();
    event.stopPropagation();
    void this.requestClose();
  }

  // Browsers may close a dialog on a second Back or Escape without asking.
  closedByBrowser(event: Event): void {
    if (!this.alive || event.target !== this.dialog().nativeElement) return;
    this.dialog().nativeElement.showModal();
    void this.requestClose();
  }

  backdrop(event: MouseEvent): void {
    // Letting go outside after selecting text in a field is not a click on the backdrop.
    const dialog = this.dialog().nativeElement;
    if (event.target === dialog && this.pressed === dialog) void this.requestClose();
  }

  unload(event: Event): void { if (this.dirty) event.preventDefault(); }

  private returnFocus(attempts = 60): void {
    setTimeout(() => {
      const active = document.activeElement;
      if (active && active !== document.body) return;
      // A list may redraw its rows after saving, so a row's button is found again by its label.
      const label = this.opener?.getAttribute('aria-label');
      const target = this.opener?.isConnected ? this.opener
        : label ? document.querySelector<HTMLElement>(`[aria-label="${CSS.escape(label)}"]`) : null;
      if (target && !target.matches(':disabled') && target.checkVisibility()) target.focus();
      else if (attempts) this.returnFocus(attempts - 1);
      else document.querySelector('main')?.focus();
    }, 30);
  }
}

@Component({
  selector: 'nw-confirm',
  imports: [Modal],
  template: `
    <nw-modal size="compact" [heading]="heading()" [description]="description()" [action]="action()" busyAction="Working…"
      [danger]="danger()" [run]="run()" (done)="done.emit()" (dismiss)="dismiss.emit()"><ng-content /></nw-modal>`,
})
export class Confirm {
  readonly heading = input.required<string>();
  readonly description = input('');
  readonly action = input.required<string>();
  readonly danger = input(true);
  readonly run = input.required<(data: FormData) => Promise<unknown>>();
  readonly done = output<void>();
  readonly dismiss = output<void>();
}

/** One setting: name, badge and detail on the left, its controls on the right. */
@Component({
  selector: 'nw-row',
  host: { class: 'setting-row' },
  template: `
    <div><strong>{{ heading() }}</strong>
      @if (badge()) { <span [class]="'badge ' + tone()">{{ badge() }}</span> }
      @if (detail()) { <small>{{ detail() }}</small> }
    </div>
    <div class="row-controls"><ng-content /></div>`,
})
export class Row {
  readonly heading = input.required<string>();
  readonly badge = input('');
  readonly tone = input<'' | 'good' | 'bad'>('');
  readonly detail = input('');
}
