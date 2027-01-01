import { Component, ElementRef, input, signal, viewChild } from '@angular/core';
import { Avatar } from './shell';

const SIZE = 256;

/** Chooses and crops a picture. Nothing is sent until the dialog is saved. */
@Component({
  selector: 'nw-avatar-field',
  imports: [Avatar],
  template: `
    @if (!image()) { <div class="inline"><nw-avatar [name]="name()" [url]="current()" />
      @if (current()) { <label class="check"><input type="checkbox" name="remove_picture">Remove picture</label> }</div> }
    <canvas #canvas class="crop" width="256" height="256" tabindex="0" role="img" [hidden]="!image()"
      aria-label="Preview. Drag, or use the arrow keys, to move the picture."
      (pointerdown)="grab($event)" (pointermove)="drag($event)" (keydown)="nudge($event)"></canvas>
    @if (image()) {
      <label>Zoom<input type="range" min="1" max="4" step="0.05" value="1" (input)="resize($any($event.target).value)"></label>
      <small>Drag the picture to move it.</small>
    }
    <label>Picture<input type="file" name="picture" accept="image/*" (change)="choose($event)"></label>`,
})
export class AvatarField {
  private readonly canvas = viewChild.required<ElementRef<HTMLCanvasElement>>('canvas');
  readonly name = input('');
  readonly current = input('');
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
    // A JPEG has no transparency, so this shows through.
    context.fillStyle = getComputedStyle(this.canvas().nativeElement).backgroundColor;
    context.fillRect(0, 0, SIZE, SIZE);
    context.drawImage(image, (SIZE - width) / 2 + this.x, (SIZE - height) / 2 + this.y, width, height);
  }

  /** The cropped picture, or null when none was chosen. */
  async cropped(): Promise<Blob | null> {
    if (!this.image()) return null;
    return new Promise(resolve => this.canvas().nativeElement.toBlob(resolve, 'image/jpeg', .9));
  }
}
