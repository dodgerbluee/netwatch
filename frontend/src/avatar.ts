import { Component, ElementRef, inject, input, output, signal, viewChild } from '@angular/core';
import { Api } from './api';
import { Modal } from './ui';

const SIZE = 256;

@Component({
  selector: 'nw-avatar-form',
  imports: [Modal],
  template: `
    <nw-modal #modal heading="Change picture" [run]="save" (dismiss)="dismiss.emit()">
      <label>Picture<input type="file" name="file" accept="image/*" required (change)="choose($event)"></label>
      <canvas #canvas class="crop" width="256" height="256" tabindex="0" role="img" [hidden]="!image()"
        aria-label="Preview. Drag, or use the arrow keys, to move the picture."
        (pointerdown)="grab($event)" (pointermove)="drag($event)" (keydown)="nudge($event)"></canvas>
      @if (image()) {
        <label>Zoom<input type="range" min="1" max="4" step="0.05" value="1" (input)="resize($any($event.target).value)"></label>
        <small>Drag the picture to move it.</small>
      }
      @if (current()) { <button extra type="button" class="quiet destructive" (click)="modal.attempt('run', remove)">Remove picture</button> }
    </nw-modal>`,
})
export class AvatarForm {
  private readonly api = inject(Api);
  private readonly canvas = viewChild.required<ElementRef<HTMLCanvasElement>>('canvas');
  readonly current = input('');
  readonly saved = output<void>();
  readonly dismiss = output<void>();
  readonly image = signal<ImageBitmap | null>(null);
  private zoom = 1;
  private x = 0;
  private y = 0;

  async choose(event: Event): Promise<void> {
    const file = (event.target as HTMLInputElement).files?.[0];
    this.image.set(file ? await createImageBitmap(file).catch(() => null) : null);
    this.zoom = 1;
    this.x = this.y = 0;
    this.draw();
  }

  grab(event: PointerEvent): void { this.canvas().nativeElement.setPointerCapture(event.pointerId); }

  drag(event: PointerEvent): void {
    if (!event.buttons) return;
    const scale = SIZE / this.canvas().nativeElement.clientWidth;
    this.move(event.movementX * scale, event.movementY * scale);
  }

  nudge(event: KeyboardEvent): void {
    const step = { ArrowLeft: [-8, 0], ArrowRight: [8, 0], ArrowUp: [0, -8], ArrowDown: [0, 8] }[event.key];
    if (!step) return;
    event.preventDefault();
    this.move(step[0], step[1]);
  }

  resize(value: string): void {
    this.zoom = Number(value);
    this.draw();
  }

  private move(x: number, y: number): void {
    this.x += x;
    this.y += y;
    this.draw();
  }

  private draw(): void {
    const image = this.image();
    const context = this.canvas().nativeElement.getContext('2d')!;
    if (!image) return;
    const scale = this.zoom * SIZE / Math.min(image.width, image.height);
    const [width, height] = [image.width * scale, image.height * scale];
    // Keep the square covered.
    this.x = Math.max(-(width - SIZE) / 2, Math.min((width - SIZE) / 2, this.x));
    this.y = Math.max(-(height - SIZE) / 2, Math.min((height - SIZE) / 2, this.y));
    context.fillStyle = 'white';
    context.fillRect(0, 0, SIZE, SIZE);
    context.drawImage(image, (SIZE - width) / 2 + this.x, (SIZE - height) / 2 + this.y, width, height);
  }

  readonly save = async () => {
    if (!this.image()) throw new Error('This browser cannot open that file. Choose a JPEG or PNG picture.');
    const blob = await new Promise<Blob | null>(resolve => this.canvas().nativeElement.toBlob(resolve, 'image/jpeg', .9));
    await this.api.send('PUT', '/api/ui/account/avatar', blob ?? undefined);
    this.saved.emit();
  };

  readonly remove = async () => {
    await this.api.send('DELETE', '/api/ui/account/avatar');
    this.saved.emit();
  };
}
