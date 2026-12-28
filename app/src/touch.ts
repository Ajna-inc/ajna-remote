// Control from a phone or tablet: tap clicks, holding right-clicks, one finger
// drags, two fingers scroll. Typing uses the on-screen keyboard.

type At = { clientX: number; clientY: number };
type Point = (at: At) => { x: number; y: number };
type Send = (event: Record<string, unknown>) => void;

const HOLD_MS = 500;
const MOVED = 8;
/** Kept in the hidden field so that Backspace has something to delete. */
const FILLER = "  ";

/** Looking closer: pinching changes the zoom, and two fingers move around in it. */
export interface Zoom {
  zoomed(): boolean;
  pinch(factor: number, about: At): void;
  pan(dx: number, dy: number): void;
}

export function setupTouch(screen: HTMLElement, typing: HTMLInputElement, point: Point, send: Send, zoom: Zoom) {
  const button = (which: number, down: boolean, at: At) =>
    send({ t: "InputMouseButton", button: which, down, ...point(at) });
  const click = (which: number, at: At) => {
    button(which, true, at);
    button(which, false, at);
  };

  let start: At | null = null;
  let last: At | null = null;
  let hold: number | undefined;
  let dragging = false;
  /** Set once a touch has been used up (held, or a second finger joined). */
  let spent = false;

  /** What two fingers are doing, once it is clear; it stays so until they lift. */
  let gesture: "pinch" | "move" | null = null;
  let apart = 0;
  let apartAtFirst = 0;
  let middleAtFirst: At | null = null;
  const spread = (touches: TouchList) =>
    Math.hypot(touches[0].clientX - touches[1].clientX, touches[0].clientY - touches[1].clientY);
  const middle = (touches: TouchList) => ({
    clientX: (touches[0].clientX + touches[1].clientX) / 2,
    clientY: (touches[0].clientY + touches[1].clientY) / 2,
  });

  screen.addEventListener("touchstart", (e) => {
    e.preventDefault(); // otherwise the web view also sends mouse events
    clearTimeout(hold);
    if (e.touches.length > 1) {
      if (dragging && last) button(0, false, last);
      dragging = false;
      spent = true;
      last = middleAtFirst = middle(e.touches);
      apart = apartAtFirst = spread(e.touches);
      gesture = null;
      return;
    }
    start = last = e.touches[0];
    dragging = spent = false;
    hold = window.setTimeout(() => {
      spent = true;
      click(2, start!);
    }, HOLD_MS);
  }, { passive: false });

  screen.addEventListener("touchmove", (e) => {
    e.preventDefault();
    if (e.touches.length > 1) {
      const now = middle(e.touches);
      const gap = spread(e.touches);
      if (!gesture) {
        const spreading = Math.abs(gap - apartAtFirst);
        const moving = Math.hypot(now.clientX - middleAtFirst!.clientX, now.clientY - middleAtFirst!.clientY);
        if (spreading > MOVED * 3 && spreading > moving) gesture = "pinch";
        else if (moving > MOVED) gesture = "move";
        else return;
      }
      const dx = now.clientX - last!.clientX;
      const dy = now.clientY - last!.clientY;
      if (gesture === "pinch") {
        zoom.pinch(gap / apart, now);
        zoom.pan(dx, dy);
      } else if (zoom.zoomed()) zoom.pan(dx, dy);
      // The picture follows the fingers, so scrolling goes the other way.
      else send({ t: "InputScroll", dx: -dx * 3, dy: -dy * 3 });
      apart = gap;
      last = now;
      return;
    }
    if (spent || !start) return;
    const now = e.touches[0];
    if (!dragging) {
      if (Math.hypot(now.clientX - start.clientX, now.clientY - start.clientY) < MOVED) return;
      clearTimeout(hold);
      dragging = true;
      button(0, true, start);
    }
    last = now;
    send({ t: "InputMouseMove", ...point(now) });
  }, { passive: false });

  const end = (e: TouchEvent) => {
    e.preventDefault();
    clearTimeout(hold);
    if (e.touches.length) return;
    if (dragging) button(0, false, last!);
    else if (!spent && start && e.type === "touchend") click(0, start);
    start = null;
    dragging = false;
  };
  screen.addEventListener("touchend", end, { passive: false });
  screen.addEventListener("touchcancel", end, { passive: false });

  const press = (code: string) => {
    send({ t: "InputKey", code, down: true });
    send({ t: "InputKey", code, down: false });
  };
  const reset = () => {
    typing.value = FILLER;
    typing.setSelectionRange(FILLER.length, FILLER.length);
  };
  const flush = () => {
    const value = typing.value;
    if (value.length < FILLER.length) press("Backspace");
    else if (value.length > FILLER.length) send({ t: "InputText", text: value.slice(FILLER.length) });
    reset();
  };
  typing.addEventListener("focus", reset);
  typing.addEventListener("input", (e) => {
    if (!(e as InputEvent).isComposing) flush();
  });
  typing.addEventListener("compositionend", flush);
  typing.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      press("Enter");
    }
  });
}
