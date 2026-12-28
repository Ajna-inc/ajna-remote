import { invoke } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { $, askName, confirmThat, el, icon, say, size, when } from "./ui";

interface Entry {
  name: string;
  path: string;
  dir: boolean;
  size: number;
  /** Unix seconds; missing or 0 when unknown. */
  modified?: number;
}
interface Listing {
  path: string;
  parent: string | null;
  entries: Entry[];
}

interface Pane {
  remote: boolean;
  root: HTMLElement;
  listing: Listing | null;
  /** Paths of the chosen entries. */
  chosen: Set<string>;
  /** Where a range started. */
  anchor: number;
}

interface Item {
  upload: boolean;
  entry: Entry;
  to: string;
  state: "waiting" | "copying" | "done" | "failed" | "stopped";
  done: number;
  total: number;
  note: string;
}

let panes: Pane[] = [];
/** This session's copies, oldest first. */
let queue: Item[] = [];
let running: Item | null = null;
/** Counts connections, so that a late answer from an earlier one is dropped. */
let generation = 0;

const send = (pane: Pane) => pane.root.querySelector<HTMLButtonElement>(".send")!;
const other = (pane: Pane) => panes.find((p) => p !== pane)!;
const chosenEntries = (pane: Pane) => pane.listing?.entries.filter((e) => pane.chosen.has(e.path)) ?? [];
const many = (n: number) => `${n} item${n === 1 ? "" : "s"}`;

function updateButtons() {
  for (const pane of panes) {
    const count = pane.chosen.size;
    send(pane).disabled = !count || !other(pane).listing;
    send(pane).classList.toggle("primary", !send(pane).disabled);
    const verb = pane.remote ? "Get" : "Send";
    send(pane).querySelector("span")!.textContent = count > 1 ? `${verb} ${many(count)}` : verb;
    const rename = pane.root.querySelector<HTMLButtonElement>(".rename");
    if (rename) rename.disabled = count !== 1;
    const remove = pane.root.querySelector<HTMLButtonElement>(".delete");
    if (remove) remove.disabled = !count;
  }
}

async function open(pane: Pane, path: string | null) {
  const from = generation;
  let listing: Listing;
  try {
    listing = await invoke<Listing>("list_files", { remote: pane.remote, path });
  } catch (error) {
    if (from === generation) say(String(error), true, "transfer-text");
    return;
  }
  if (from !== generation) return;
  // The same folder again keeps what is still in it chosen.
  const same = pane.listing?.path === listing.path;
  pane.chosen = new Set(listing.entries.map((e) => e.path).filter((p) => same && pane.chosen.has(p)));
  pane.listing = listing;
  render(pane);
}

/** Show what is chosen without rebuilding the rows, which would drop focus. */
function mark(pane: Pane) {
  pane.root.querySelectorAll<HTMLElement>("li[data-path]").forEach((row) => {
    const on = pane.chosen.has(row.dataset.path!);
    row.classList.toggle("sel", on);
    row.querySelector("input")!.checked = on;
    row.querySelector(".file-row")!.setAttribute("aria-pressed", String(on));
  });
  updateButtons();
}

function choose(pane: Pane, index: number, how: { add?: boolean; range?: boolean }) {
  const entries = pane.listing!.entries;
  const path = entries[index].path;
  if (how.range) {
    const [a, b] = [Math.min(pane.anchor, index), Math.max(pane.anchor, index)];
    pane.chosen = new Set(entries.slice(a, b + 1).map((e) => e.path));
  } else {
    if (!how.add) pane.chosen = new Set([path]);
    else if (!pane.chosen.delete(path)) pane.chosen.add(path);
    pane.anchor = index;
  }
  mark(pane);
}

function render(pane: Pane) {
  const listing = pane.listing!;
  const path = pane.root.querySelector<HTMLElement>(".path")!;
  path.textContent = listing.path;
  path.title = listing.path;
  pane.root.querySelector<HTMLButtonElement>(".up")!.disabled = listing.parent === null;
  const list = pane.root.querySelector("ul")!;
  const hadFocus = pane.root.contains(document.activeElement);
  list.replaceChildren(
    ...listing.entries.map((entry, index) => {
      const item = el("li", "tr");
      item.dataset.path = entry.path;
      const box = el("input");
      box.type = "checkbox";
      box.setAttribute("aria-label", `Select ${entry.name}`);
      box.onclick = (e) => choose(pane, index, { add: true, range: e.shiftKey });
      const row = el("button", "file-row");
      row.type = "button";
      row.append(icon(entry.dir ? "folder" : "file"), el("span", "file-name", entry.name));
      row.title = entry.name;
      const date = when(entry.modified);
      const bytes = entry.dir ? "" : size(entry.size);
      row.onclick = (e) => {
        // Touch has no double-click: a tap opens a folder, the box chooses it.
        if (entry.dir && document.body.classList.contains("phone")) return void open(pane, entry.path);
        const add = e.metaKey || e.ctrlKey || document.body.classList.contains("phone");
        choose(pane, index, { add, range: e.shiftKey });
      };
      row.ondblclick = () => entry.dir && void open(pane, entry.path);
      row.onkeydown = (e) => {
        if (e.key === "Enter" && entry.dir) {
          e.preventDefault();
          void open(pane, entry.path);
        }
      };
      item.append(
        box,
        row,
        el("span", "modified", date),
        el("span", "bytes", bytes || "—"),
        el("span", "sub", [date, bytes].filter(Boolean).join(" · ")),
      );
      return item;
    }),
  );
  if (listing.entries.length === 0) list.append(el("li", "empty", "This folder is empty."));
  mark(pane);
  // Rebuilding the list (or disabling Up) must not drop the keyboard's place.
  const active = document.activeElement as HTMLButtonElement | null;
  if (hadFocus && (!active || !pane.root.contains(active) || active.disabled))
    (list.querySelector<HTMLElement>(".file-row") ?? pane.root.querySelector<HTMLElement>(".new-folder"))?.focus();
}

// ---------------------------------------------------------------- transfers

function note(item: Item) {
  if (item.state === "waiting") return "Waiting";
  if (item.state !== "copying") return item.note;
  if (!item.total) return "Copying…";
  const percent = Math.floor((item.done / item.total) * 100);
  return `${size(item.done)} of ${size(item.total)} · ${percent}%`;
}

function renderQueue() {
  const list = $("queue");
  const focused = (document.activeElement as HTMLElement | null)?.dataset.transfer;
  list.replaceChildren(
    ...queue.map((item, index) => {
      const row = el("li", `xr ${item.state}`);
      const way = icon(item.upload ? "up" : "down");
      const name = el("span", "clip", item.entry.name);
      name.title = `${item.upload ? "Send" : "Get"} ${item.entry.name}`;
      const bar = el("progress");
      bar.max = 1;
      bar.value = item.total ? item.done / item.total : 0;
      bar.setAttribute("aria-label", `Copy progress of ${item.entry.name}`);
      if (item.state !== "copying") bar.className = "idle";
      row.append(way, name, bar, el("span", "xnote small muted", note(item)));
      if (item.state === "waiting" || item.state === "copying") {
        const stop = el("button", "btn quiet icon-only");
        stop.type = "button";
        stop.dataset.transfer = String(index);
        stop.setAttribute("aria-label", `Cancel ${item.entry.name}`);
        stop.title = "Cancel";
        stop.append(icon("x"));
        stop.onclick = () => cancel(item);
        row.append(stop);
      } else row.append(item.state === "done" ? icon("check") : icon("x"));
      return row;
    }),
  );
  if (focused !== undefined) list.querySelector<HTMLElement>(`[data-transfer="${focused}"]`)?.focus();
}

/** Progress changes often: update the one row rather than the whole list. */
function renderProgress(item: Item) {
  const row = $("queue").children[queue.indexOf(item)];
  if (!row) return;
  row.querySelector("progress")!.value = item.total ? item.done / item.total : 0;
  row.querySelector(".xnote")!.textContent = note(item);
}

function cancel(item: Item) {
  if (item.state === "waiting") {
    item.state = "stopped";
    item.note = "Cancelled";
    renderQueue();
  } else if (item === running) void invoke("cancel_transfer");
}

async function pump() {
  if (running) return;
  const item = queue.find((i) => i.state === "waiting");
  if (!item) return;
  running = item;
  item.state = "copying";
  const from = generation;
  const name = item.entry.name;
  say(`Copying ${name}…`, false, "transfer-text");
  renderQueue();
  let changed = true;
  try {
    const done = await invoke<string>("transfer", {
      upload: item.upload,
      folder: item.entry.dir,
      from: item.entry.path,
      to: item.to,
    });
    if (from !== generation) return;
    item.state = "done";
    // Say more than "Done" when the answer does: another name, or what was left out.
    const plain = done === `Copied ${name}.`;
    item.note = plain ? `Done · ${size(item.entry.size)}` : done;
    say(done, false, "transfer-text");
  } catch (error) {
    if (from !== generation) return;
    if (String(error) === "Cancelled.") {
      item.state = "stopped";
      item.note = item.entry.dir ? "Cancelled. Files already copied were kept." : "Cancelled. Nothing was saved.";
      changed = item.entry.dir;
    } else {
      item.state = "failed";
      item.note = String(error);
      changed = item.entry.dir;
    }
    say(`${name}: ${item.note}`, item.state === "failed", "transfer-text");
  }
  running = null;
  renderQueue();
  // Show what arrived, if that folder is still on screen.
  const target = panes.find((p) => p.remote === item.upload);
  if (changed && target?.listing?.path === item.to) await open(target, item.to);
  void pump();
}

function copy(from: Pane) {
  const to = other(from).listing?.path;
  const entries = chosenEntries(from);
  if (!to || !entries.length) return;
  for (const entry of entries)
    queue.push({ upload: !from.remote, entry, to, state: "waiting", done: 0, total: 0, note: "" });
  from.chosen.clear();
  mark(from);
  renderQueue();
  void pump();
}

// ---------------------------------------------------------------- changes

/** Run a change on one side, then show the folder again. */
async function change(pane: Pane, path: string, run: () => Promise<unknown>, done: string) {
  const from = generation;
  try {
    await run();
  } catch (error) {
    if (from !== generation) return;
    say(String(error), true, "transfer-text");
    // Part of it may have been done: show what is there now.
    return open(pane, path);
  }
  if (from !== generation) return;
  say(done, false, "transfer-text");
  await open(pane, path);
}

async function newFolder(pane: Pane) {
  const dir = pane.listing?.path;
  const from = generation;
  const name = dir && (await askName("New folder"));
  if (!dir || !name || from !== generation) return;
  await change(pane, dir, () => invoke("new_folder", { remote: pane.remote, dir, name }), `Made ${name}.`);
}

async function rename(pane: Pane) {
  const [entry, more] = chosenEntries(pane);
  const dir = pane.listing?.path;
  if (!entry || more || !dir) return;
  const from = generation;
  const name = await askName("Rename", entry.name);
  if (!name || name === entry.name || from !== generation) return;
  await change(pane, dir, () => invoke("rename_remote", { path: entry.path, name }), `Renamed to ${name}.`);
}

async function remove(pane: Pane) {
  const entries = chosenEntries(pane);
  const dir = pane.listing?.path;
  if (!entries.length || !dir) return;
  const [one] = entries;
  const single = entries.length === 1;
  const from = generation;
  const yes = await confirmThat(
    single ? `Delete ${one.name}?` : `Delete ${many(entries.length)}?`,
    single
      ? `The ${one.dir ? "folder and everything in it" : "file"} on their computer is moved to their Trash.`
      : "They, and everything in any folder among them, are moved to the Trash on their computer.",
    "Delete",
  );
  if (!yes || from !== generation) return;
  await change(
    pane,
    dir,
    async () => {
      for (const entry of entries) await invoke("delete_remote", { path: entry.path });
    },
    single ? `Deleted ${one.name}.` : `Deleted ${many(entries.length)}.`,
  );
}

// ---------------------------------------------------------------- the panel

function shown(on: boolean) {
  // A passing note about the picture would only cover the lists.
  if (on) $("toast").hidden = true;
  $("files").hidden = !on;
  $("screen").inert = on;
  $("open-files").setAttribute("aria-pressed", String(on));
  $("show-screen").setAttribute("aria-pressed", String(!on));
}

export function openFiles() {
  shown(true);
  for (const pane of panes) void open(pane, pane.listing?.path ?? null);
  const phone = document.body.classList.contains("compact");
  (phone ? $("close-files") : $("pane-local").querySelector<HTMLElement>(".new-folder")!).focus();
}

export function closeFiles() {
  shown(false);
}

/** The connection is gone: nothing listed or waiting holds any more. */
export function stopFiles() {
  generation++;
  running = null;
  for (const item of queue) {
    if (item.state !== "waiting" && item.state !== "copying") continue;
    item.state = "stopped";
    item.note = "Stopped. The connection was lost or not allowed.";
  }
  for (const pane of panes) {
    pane.listing = null;
    pane.chosen.clear();
    pane.root.querySelector("ul")!.replaceChildren();
    pane.root.querySelector(".path")!.textContent = "";
  }
  shown(false);
  renderQueue();
  updateButtons();
}

/** The session is over, and its history with it. */
export function endFiles() {
  queue = [];
  stopFiles();
  say("Select files, then send or get them.", false, "transfer-text");
}

export function setupFiles() {
  panes = [false, true].map((remote) => ({
    remote,
    root: $(remote ? "pane-remote" : "pane-local"),
    listing: null,
    chosen: new Set<string>(),
    anchor: 0,
  }));
  for (const pane of panes) {
    pane.root.querySelector<HTMLButtonElement>(".up")!.onclick = () => open(pane, pane.listing?.parent ?? null);
    send(pane).onclick = () => copy(pane);
    const tool = (name: string, run: (pane: Pane) => void) => {
      const node = pane.root.querySelector<HTMLButtonElement>(name);
      if (node) node.onclick = () => run(pane);
    };
    tool(".new-folder", newFolder);
    tool(".rename", rename);
    tool(".delete", remove);
    pane.root.addEventListener("keydown", (e) => {
      if (!pane.remote) return;
      if (e.key === "F2") void rename(pane);
      else if (e.key === "Delete" || (e.key === "Backspace" && e.metaKey)) void remove(pane);
      else return;
      e.preventDefault();
    });
  }
  document.querySelectorAll<HTMLButtonElement>("#files .segments button").forEach((button) => {
    button.onclick = () => {
      $("files").dataset.side = button.dataset.side;
      for (const b of button.parentElement!.children) b.setAttribute("aria-pressed", String(b === button));
    };
  });
  void listen<{ name: string; done: number; total: number }>("transfer", (e) => {
    const item = running;
    if (!item) return;
    const { name, done, total } = e.payload;
    item.done = done;
    item.total = total;
    // In a folder, say which file; only when it changes, to not repeat it.
    if (item.entry.dir) {
      const text = `Copying ${name}…`;
      if ($("transfer-text").textContent !== text) say(text, false, "transfer-text");
    }
    renderProgress(item);
  });
}
