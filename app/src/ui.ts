// Small shared helpers and the icon set (24px grid, 1.75 stroke).

export const $ = <T extends HTMLElement = HTMLElement>(id: string) => document.getElementById(id) as T;
export const input = (id: string) => $<HTMLInputElement>(id);
export const dialog = (id: string) => $<HTMLDialogElement>(id);

export function el<K extends keyof HTMLElementTagNameMap>(tag: K, className = "", text = "") {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text) node.textContent = text;
  return node;
}

const PATHS: Record<string, string> = {
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14M20 20l-4-4",
  key: "M15 4a5 5 0 1 0 0 10 5 5 0 0 0 0-10M11.5 12.5L4 20M7 17l2 2",
  arrow: "M5 12h14M13 6l6 6-6 6",
  back: "M15 5l-7 7 7 7",
  gear: "M4 7h10M18 7h2M4 17h2M10 17h10M16 5v4M8 15v4",
  copy: "M9 9h11v11H9zM5 15H4V4h11v1",
  screen: "M3 5h18v11H3zM9 20h6M12 16v4",
  star: "M12 4l2.5 5 5.5.8-4 3.9 1 5.5-5-2.6-5 2.6 1-5.5-4-3.9 5.5-.8z",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  grid: "M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z",
  list: "M8 6h12M8 12h12M8 18h12M4 6h.01M4 12h.01M4 18h.01",
  folder: "M3 6h6l2 2h10v11H3z",
  "folder-plus": "M3 6h6l2 2h10v11H3zM12 11v5M9.500 13.500h5",
  file: "M6 3h8l4 4v14H6zM14 3v4h4",
  chat: "M4 5h16v11H9l-5 4z",
  keyboard: "M3 6h18v12H3zM7 10h.01M11 10h.01M15 10h.01M18 10h.01M7 14h10",
  keys: "M7 7h10a3 3 0 0 1 0 6H7a3 3 0 0 1 0-6M8 17h8",
  clip: "M8 5H6v16h12V5h-2M9 3h6v4H9z",
  bolt: "M13 3L5 13h6l-1 8 8-11h-6z",
  rec: "M12 5a7 7 0 1 0 0 14 7 7 0 0 0 0-14M12 10a2 2 0 1 0 0 4 2 2 0 0 0 0-4",
  display: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  expand: "M4 9V4h5M20 9V4h-5M4 15v5h5M20 15v5h-5",
  x: "M6 6l12 12M18 6L6 18",
  up: "M12 19V6M6 11l6-6 6 6",
  down: "M12 5v13M6 13l6 6 6-6",
  check: "M5 12l5 5L19 7",
  lock: "M6 11h12v9H6zM9 11V8a3 3 0 0 1 6 0v3",
  mouse: "M7 9a5 5 0 0 1 10 0v6a5 5 0 0 1-10 0zM12 7v4",
  shield: "M12 3l8 3v6c0 5-4 8-8 9-4-1-8-4-8-9V6z",
  camera: "M4 8h4l2-3h4l2 3h4v11H4zM12 10a3 3 0 1 0 0 6 3 3 0 0 0 0-6",
  server: "M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01",
  edit: "M5 19h4L19 9l-4-4L5 15zM13 7l4 4",
  trash: "M5 7h14M10 7V4h4v3M7 7l1 13h8l1-13",
  clock: "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16M12 8v4l3 2",
};

export function icon(name: string) {
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", "0 0 24 24");
  svg.setAttribute("aria-hidden", "true");
  svg.classList.add("icon", `i-${name}`);
  const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
  path.setAttribute("d", PATHS[name] ?? "");
  svg.append(path);
  return svg;
}

export function placeIcons() {
  document.querySelectorAll<HTMLElement>("[data-icon]").forEach((node) => node.prepend(icon(node.dataset.icon!)));
}

/** A code to be read out, a tile to a digit. The text stays as it was. */
export function codeTiles(node: HTMLElement, code: string) {
  node.replaceChildren(...[...code].map((c) => el("span", c === " " ? "gap" : "digit", c)));
}

/** 1234567890 → 123 456 7890 */
export const grouped = (number: string) => number.replace(/^(\d{3})(\d{3})(\d{4})$/, "$1 $2 $3");

/** Addresses are long; people compare the first twelve characters. */
export const shortCode = (address: string) => address.slice(0, 12).replace(/(.{4})(?=.)/g, "$1 ");

export function size(bytes: number) {
  if (bytes < 1024) return `${bytes} B`;
  const units = ["KB", "MB", "GB", "TB"];
  let value = bytes;
  let unit = -1;
  do {
    value /= 1024;
    unit++;
  } while (value >= 1024 && unit < units.length - 1);
  return `${value.toFixed(value < 10 ? 1 : 0)} ${units[unit]}`;
}

export interface Access {
  control: boolean;
  clipboard: boolean;
  files: boolean;
}

/** 75 → 01:15, 3700 → 1:01:40 */
export function duration(since: number) {
  const total = Math.max(0, Math.floor((Date.now() - since) / 1000));
  const two = (n: number) => String(n).padStart(2, "0");
  const hours = Math.floor(total / 3600);
  return `${hours ? `${hours}:` : ""}${two(Math.floor(total / 60) % 60)}:${two(total % 60)}`;
}

/** A file's change time (unix seconds), or nothing if it is not known. */
export function when(seconds: number | undefined, now = new Date()) {
  if (!seconds) return "";
  const date = new Date(seconds * 1000);
  const days = (from: Date) => new Date(from.getFullYear(), from.getMonth(), from.getDate()).getTime();
  const ago = Math.round((days(now) - days(date)) / 86_400_000);
  if (ago === 0) return `Today ${date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
  if (ago === 1) return "Yesterday";
  const year = date.getFullYear() === now.getFullYear() ? undefined : "numeric";
  return date.toLocaleDateString([], { day: "numeric", month: "short", year });
}

/** Arrows, Home and End move among the buttons of a menu. */
export function arrowKeys(e: KeyboardEvent, menu: HTMLElement) {
  const items = [...menu.querySelectorAll<HTMLElement>("button, input")].filter((n) => n.offsetParent !== null);
  const at = items.indexOf(document.activeElement as HTMLElement);
  const to =
    e.key === "ArrowDown" ? at + 1 : e.key === "ArrowUp" ? at - 1 : e.key === "Home" ? 0 : e.key === "End" ? -1 : null;
  if (to === null || !items.length) return;
  e.preventDefault();
  items[(to + items.length) % items.length].focus();
}

/** Put a floating panel at a point, kept inside the window. */
export function place(panel: HTMLElement, x: number, y: number) {
  const { width, height } = panel.getBoundingClientRect();
  panel.style.left = `${Math.max(8, Math.min(x, innerWidth - width - 8))}px`;
  panel.style.top = `${Math.max(8, Math.min(y, innerHeight - height - 8))}px`;
}

export function say(text: string, isError = false, id = "message") {
  $(id).textContent = text;
  $(id).classList.toggle("error", isError);
}

/** Ask before something that cannot easily be undone. */
export function confirmThat(title: string, text: string, action: string, danger = true) {
  const box = dialog("confirm");
  $("confirm-title").textContent = title;
  $("confirm-text").textContent = text;
  $("confirm-ok").textContent = action;
  // Red is for what removes or blocks something.
  $("confirm-ok").className = danger ? "btn danger-fill" : "btn primary";
  return new Promise<boolean>((done) => {
    const finish = (yes: boolean) => {
      box.close();
      done(yes);
    };
    $("confirm-ok").onclick = () => finish(true);
    $("confirm-cancel").onclick = () => finish(false);
    box.oncancel = () => done(false);
    box.showModal();
  });
}

/** Ask for a name; `null` if dismissed. */
export function askName(title: string, value = "") {
  const box = dialog("name-dialog");
  $("name-title").textContent = title;
  input("name-text").value = value;
  return new Promise<string | null>((done) => {
    const finish = (name: string | null) => {
      box.close();
      done(name);
    };
    $("name-ok").onclick = () => finish(input("name-text").value.trim() || null);
    $("name-cancel").onclick = () => finish(null);
    input("name-text").onkeydown = (e) => {
      if (e.key === "Enter") finish(input("name-text").value.trim() || null);
    };
    box.oncancel = () => done(null);
    box.showModal();
    input("name-text").select();
  });
}
