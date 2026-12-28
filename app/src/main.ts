import { invoke, Channel } from "@tauri-apps/api/core";
import { listen } from "@tauri-apps/api/event";
import { chatWith, openChat, receiveChat, setupChat } from "./chat";
import { asksInstead, isWarning, mayAllow } from "./consent";
import { openFiles, setupFiles } from "./files";
import {
  arrange, expectSession, fromRemote, live, reconnected, reconnecting, reconnectWaiting, setupSession, showSession,
  takeClipboard, tickFps, toast,
} from "./session";
import { blockComputer, loadHistory, setupHistory } from "./history";
import { mayLeaveSettings, nameTrusted, renderLists, setupSettings, showSettings } from "./settings";
import { inviteText, readInvite } from "./invite";
import { forgetPicture, pictureOf } from "./pictures";
import { draw } from "./video";
import {
  $, Access, arrowKeys, confirmThat, dialog, duration, el, grouped, icon, input, place, placeIcons, say, shortCode, codeTiles,
} from "./ui";

interface Peer {
  id: string;
  label: string;
  name: string;
  favorite: boolean;
  has_password: boolean;
}

export interface Status {
  number: string | null;
  number_problem: string | null;
  computer_code: string;
  address: string;
  online: boolean;
  accepting: boolean;
  unattended: boolean;
  has_password: boolean;
  server: string;
  /** Why that server is not used. */
  server_error: string | null;
  recent: Peer[];
  access: Access;
  trusted: string[];
  /** Those of them let in without asking. */
  unasked: string[];
  only_trusted: boolean;
  two_factor: boolean;
  min_password_len: number;
  discoverable: boolean;
  needs_screen_permission: boolean;
  needs_input_permission: boolean;
  autostart_supported: boolean;
  autostart: boolean;
  show_online: boolean;
  simulated: boolean;
  mobile: boolean;
  autodial: [string, string, string] | null;
  /** Why the settings cannot be read, while they cannot. */
  settings_error: string | null;
  blocked: { address: string; number: string | null; name: string | null; since: number }[];
  remembered: Record<string, Access>;
}

// ---------------------------------------------------------------- home

let status: Status | null = null;
let copied = false;
/** When the server stopped being reachable. */
let offlineSince: number | null = null;
const OFFLINE_AFTER_MS = 8000;

function problem(text: string) {
  $("problem").hidden = !text;
  // Only when it changes, so that it is not announced every second.
  if ($("problem-text").textContent !== text) $("problem-text").textContent = text;
  $("problem-settings").hidden = !status;
}

/** Damaged settings are left alone, and meanwhile nobody is let in. */
function settingsProblem(s: Status) {
  $("settings-error").hidden = !s.settings_error;
  const title = s.mobile ? "Your settings cannot be read." : "Nobody can connect: your settings cannot be read.";
  const text = s.settings_error ? `${s.settings_error} Repair that file, or move it elsewhere to start afresh.` : "";
  // Only when it changes, so that it is not announced every second.
  if ($("settings-error-text").textContent === text) return;
  $("settings-error-title").textContent = title;
  $("settings-error-text").textContent = text;
}

/** Something on the home screen did not work; say so where it can be seen. */
function failed(error: unknown) {
  say(String(error), true);
  $("message").scrollIntoView({ block: "nearest" });
}

async function refresh() {
  try {
    status = await invoke<Status>("status");
  } catch (error) {
    status = null;
    showNet("off", "Not working");
    $("mine").hidden = true;
    problem(`The app could not start: ${error}`);
    return;
  }
  const s = status;
  $("mine").hidden = false;
  offlineSince = s.online ? null : (offlineSince ?? Date.now());
  const unreachable = offlineSince !== null && Date.now() - offlineSince >= OFFLINE_AFTER_MS;
  problem(
    s.server_error ??
    (!s.number && !unreachable && s.number_problem ? s.number_problem : null) ??
    (!unreachable
      ? ""
      : s.server
        ? `Cannot reach the server ${s.server.split("#")[0]}. Check your internet connection, or the address in Settings.`
        : "Cannot reach the network. Check your internet connection."),
  );
  // Without a server there is no number, so the long address is all there is.
  const long = !s.server;
  const target = input("target");
  target.inputMode = s.mobile && !long ? "numeric" : "text";
  target.placeholder = long
    ? "Paste their address, or a saved name"
    : s.mobile
      ? "Enter their number"
      : "Enter their number, or a saved name";
  $("target-label").textContent = long ? "Connect to their address" : "Connect to their number";
  $("mine-label").textContent = long ? "Your address" : "Your number";
  showNumber(long ? s.address : s.number, long);
  $("computer-code-mine").textContent = s.computer_code;
  $("copy-text").textContent = copied ? "Copied" : "Copy";
  $("copy").title = long ? "Copy address" : "Copy number";
  $<HTMLButtonElement>("copy").disabled = !long && !s.number;
  // A long address needs no code, so there is nothing to bundle.
  $("copy-invite").hidden = long || !s.number;
  input("accepting").checked = s.accepting;
  input("accepting").disabled = !!s.settings_error;
  settingsProblem(s);
  $("nav-password-state").textContent = s.unattended || s.unasked.length ? "On" : "Off";
  const state = !s.online ? "wait" : s.accepting ? "ready" : "off";
  showNet(
    state,
    (state === "wait"
      ? s.server_error ? "Server address refused" : unreachable ? "Server unreachable" : "Connecting to server…"
      : state === "ready" ? "Ready · encrypted" : "Not accepting connections") + (s.simulated ? " · simulation" : ""),
  );

  const missing = [
    s.needs_screen_permission && "Screen Recording",
    s.needs_input_permission && "Accessibility",
  ].filter(Boolean);
  $("permissions").hidden = missing.length === 0;
  const lacking = s.needs_screen_permission ? "To be seen and controlled" : "To be controlled";
  const text = `${lacking}, this app needs ${missing.join(" and ")} switched on in System Settings. Then quit it and open it again.`;
  // Only when it changes, so that it is not announced every second.
  if ($("permission-text").textContent !== text) $("permission-text").textContent = text;
  $("grant-screen").hidden = !s.needs_screen_permission;
  $("grant-input").hidden = !s.needs_input_permission;

  document.body.classList.toggle("phone", s.mobile);
  if (s.mobile) {
    for (const node of [$("pane-local").querySelector("h3")!, document.querySelector('#files [data-side="local"]')!])
      node.textContent = "This phone";
  }
  arrange();
  renderRecent(s.recent);
  syncRemember();
  renderLists();
  void checkOnline();
}

/** The number in its three groups, or the long address. */
let shownNumber = "";
function showNumber(value: string | null, long: boolean) {
  const key = `${long} ${value}`;
  if (key === shownNumber) return; // leaves a selection alone
  shownNumber = key;
  const code = $("address");
  code.className = long ? "address" : "number";
  if (long || !value) return void (code.textContent = value ?? "Getting one…");
  // Spaces between the groups, so that it is read and copied as it is said.
  code.replaceChildren(...grouped(value).split(" ").flatMap((part, i) => [i ? " " : "", el("span", "", part)]));
}

function showNet(state: string, text: string) {
  for (const id of ["net", "net-top"]) {
    $(id).dataset.state = state;
    const label = $(id).lastElementChild!;
    // On a phone there is little room beside the title.
    const short = id === "net-top" ? text.replace(" · encrypted", "") : text;
    if (label.textContent !== short) label.textContent = short;
  }
}

/** The saved computers that what is typed refers to: by address, number or name. */
function typedPeers() {
  const target = input("target").value.trim();
  if (!target || !status) return [];
  const digits = target.replace(/[\s-]/g, "");
  const exact = status.recent.filter((p) => p.id === target || (p.label !== "" && p.label === digits));
  if (exact.length) return exact;
  return status.recent.filter((p) => p.name && p.name.toLowerCase() === target.toLowerCase());
}
const typedPeer = () => {
  const found = typedPeers();
  return found.length === 1 ? found[0] : undefined;
};

/** "Remember" shows what is true of the computer named, so that unticking it means something. */
let rememberFor = "";
function syncRemember() {
  const peer = typedPeer();
  const saved = peer?.has_password ? peer.id : "";
  if (saved === rememberFor) return;
  rememberFor = saved;
  input("remember").checked = saved !== "";
  input("password").placeholder = saved ? "Saved. Type to change it." : "";
}

async function forgetPassword(peer: Peer) {
  await invoke("forget_password", { address: peer.id });
  peer.has_password = false;
  await refresh();
}

const displayName = (peer: Peer) => peer.name || (peer.label ? grouped(peer.label) : shortCode(peer.id));

let renaming: Peer | null = null;
let shownRecent = "";
let layout = localStorage.getItem("layout") === "list" ? "list" : "grid";

function setLayout(to: string) {
  layout = to;
  localStorage.setItem("layout", to);
  $("view-grid").setAttribute("aria-pressed", String(to === "grid"));
  $("view-list").setAttribute("aria-pressed", String(to === "list"));
  $("recent").classList.toggle("list", to === "list");
}

/** Put a computer in the address bar. A password typed for another one does
 * not go along with it. */
function fillTarget(value: string, peer?: Peer) {
  const current = input("target").value.trim();
  const same = typedPeer() ? typedPeer() === peer : current === value;
  if (current && !same) input("password").value = input("code").value = "";
  input("target").value = value;
  input("computer-code").value = "";
  syncRemember();
}

/** The computer code the last invite filled in: it belongs to that number. */
let invitedCode = "";

/** An invite pasted as the target fills in the number and the code. */
function takeInvite(): boolean {
  const invite = readInvite(input("target").value);
  if (!invite) return false;
  input("target").value = grouped(invite.number);
  input("computer-code").value = invitedCode = invite.code;
  syncRemember();
  return true;
}

/** Connect to a saved computer from its tile or menu. */
function dialPeer(peer: Peer, files = false) {
  // By number when we have one, so a moved number is noticed.
  fillTarget(peer.label ? grouped(peer.label) : peer.id, peer);
  void connect(peer.id, files);
}

function withPassword(peer: Peer) {
  fillTarget(peer.label ? grouped(peer.label) : peer.id, peer);
  $<HTMLDetailsElement>("password-box").open = true;
  say(peer.has_password ? "A password is saved. Press Connect, or type another." : "Type their password, then press Connect.");
  $("password").focus();
}

function editPeer(peer: Peer) {
  renaming = peer;
  input("rename-text").value = peer.name;
  $("saved-password").hidden = !peer.has_password;
  $("forget-password").hidden = false;
  $("saved-password-text").textContent = "A password is saved for this computer.";
  dialog("rename").showModal();
  input("rename-text").select();
}

async function removePeer(peer: Peer) {
  const yes = await confirmThat(
    `Remove ${displayName(peer)}?`,
    peer.has_password
      ? "Its name, favourite star and saved password are forgotten."
      : "Its name and favourite star are forgotten.",
    "Remove",
  );
  if (!yes) return;
  try {
    await invoke("forget_peer", { address: peer.id });
    forgetPicture(peer.id);
    await refresh();
  } catch (error) {
    failed(error);
  }
}

// ------------------------------------------------------ who is online

/** Saved computers the server says are online and letting us know; null while
 * nobody can say, so that nothing is claimed. */
let online: Set<string> | null = null;
let onlineFor = "";
let onlineAsked = 0;
let askingOnline = false;
const ONLINE_EVERY_MS = 20_000;

/** Ask again now and then, and at once when the list of computers changes. */
async function checkOnline() {
  const s = status;
  if (!s || askingOnline || document.hidden) return;
  const peers = s.recent.map((p) => p.id).sort().join();
  if (peers === onlineFor && Date.now() - onlineAsked < ONLINE_EVERY_MS) return;
  onlineFor = peers;
  onlineAsked = Date.now();
  if (!peers || !s.server || !s.online) return void (online = null);
  askingOnline = true;
  try {
    online = new Set(await invoke<string[]>("online_computers"));
  } catch {
    online = null;
  } finally {
    askingOnline = false;
  }
  if (status) renderRecent(status.recent);
}

/** "Online" or "Offline" beside a saved computer. */
function presence(peer: Peer) {
  if (!online) return null;
  const on = online.has(peer.id);
  const badge = el("span", on ? "presence on" : "presence");
  badge.setAttribute("aria-hidden", "true"); // the button's name says it
  badge.title = on ? "Online now" : "Offline, or not showing this computer that it is on";
  badge.append(el("span", "dot"), el("span", "", on ? "Online" : "Offline"));
  return badge;
}

// ------------------------------------------------ a tile's menu

/** Where the keyboard goes back to when the menu closes. */
let menuOwner = "";

function closeContextMenu(restore = true) {
  const menu = $("context-menu");
  if (menu.hidden) return;
  menu.hidden = true;
  document.querySelector(".tile.sel")?.classList.remove("sel");
  if (restore) document.querySelector<HTMLElement>(`[data-key="${CSS.escape(menuOwner)}"]`)?.focus();
}

function openContextMenu(peer: Peer, tile: HTMLElement, x: number, y: number, owner: string) {
  closeContextMenu(false);
  menuOwner = owner;
  tile.classList.add("sel");
  const menu = $("context-menu");
  const item = (glyph: string, label: string, run: () => unknown, key = "", className = "") => {
    const button = el("button", `mi ${className}`);
    button.type = "button";
    button.setAttribute("role", "menuitem");
    button.append(icon(glyph), el("span", "grow", label));
    if (key) button.append(el("kbd", "", key));
    button.onclick = () => {
      closeContextMenu();
      void run();
    };
    return button;
  };
  const connectItem = item("arrow", "Connect", () => dialPeer(peer), "↵");
  const filesItem = item("folder", "Connect for files", () => dialPeer(peer, true));
  connectItem.disabled = filesItem.disabled = connecting;
  menu.replaceChildren(
    connectItem,
    filesItem,
    item("key", "Connect with a password", () => withPassword(peer)),
    el("hr"),
    item("star", peer.favorite ? "Remove from favourites" : "Add to favourites", async () => {
      try {
        await invoke("favorite_peer", { address: peer.id, favorite: !peer.favorite });
        await refresh();
        document.querySelector<HTMLElement>(`[data-key="${CSS.escape(owner)}"]`)?.focus();
      } catch (error) {
        failed(error);
      }
    }),
    item("edit", "Rename", () => editPeer(peer), "F2"),
  );
  if (peer.has_password)
    menu.append(
      item("lock", "Forget password", async () => {
        try {
          await forgetPassword(peer);
          say("Saved password forgotten.");
        } catch (error) {
          failed(error);
        }
      }),
    );
  menu.append(item("trash", "Remove", () => removePeer(peer), "⌫", "danger"));
  menu.hidden = false;
  menu.style.left = menu.style.top = "";
  if (!document.body.classList.contains("compact")) place(menu, x, y);
  (menu.querySelector("button:not(:disabled)") as HTMLElement).focus();
}

function makeTile(peer: Peer) {
  const name = displayName(peer);
  const tile = el("li", "tile");
  const thumb = el("button", "thumb");
  thumb.type = "button";
  thumb.dataset.key = `${peer.id} go`;
  thumb.disabled = connecting;
  const state = online ? (online.has(peer.id) ? ", online" : ", offline") : "";
  thumb.setAttribute("aria-label", `Connect to ${name}${peer.favorite ? ", favourite" : ""}${state}`);
  // What their screen looked like last time, else their number.
  const saved = pictureOf(peer.id);
  if (saved) {
    const image = el("img");
    image.src = saved;
    image.alt = "";
    thumb.append(image);
  } else thumb.append(el("span", "big-number", peer.label ? grouped(peer.label) : shortCode(peer.id)), icon("screen"));
  if (dialing === peer.id) thumb.append(el("span", "dialing", "Connecting…"));
  thumb.onclick = () => dialPeer(peer);
  if (peer.favorite) {
    const star = el("span", "star");
    star.append(icon("star"));
    tile.append(star);
  }

  const number = peer.label ? grouped(peer.label) : shortCode(peer.id);
  const detail = [peer.name ? number : "No name yet", peer.has_password ? "Password saved" : ""]
    .filter(Boolean)
    .join(" · ");
  const who = el("div", "grow");
  who.append(el("p", "strong clip", name), el("p", "small muted clip", detail));
  who.title = `${name}\n${detail}`;
  const seen = presence(peer);
  if (seen && dialing !== peer.id) thumb.append(seen);
  const more = el("button", "btn quiet icon-only");
  more.type = "button";
  more.dataset.key = `${peer.id} more`;
  more.setAttribute("aria-haspopup", "menu");
  more.setAttribute("aria-label", `More for ${name}`);
  more.title = "More";
  more.append(icon("more"));
  more.onclick = () => {
    const at = more.getBoundingClientRect();
    openContextMenu(peer, tile, at.left, at.bottom + 4, more.dataset.key!);
  };
  const meta = el("div", "meta");
  meta.append(who, more);
  tile.append(thumb, meta);

  tile.oncontextmenu = (e) => {
    e.preventDefault();
    // Opened from the keyboard, there is no pointer position to use.
    const at = tile.getBoundingClientRect();
    openContextMenu(peer, tile, e.clientX || at.left + 8, e.clientY || at.bottom - 48, thumb.dataset.key!);
  };
  tile.onkeydown = (e) => {
    const owner = (e.target as HTMLElement).dataset.key ?? thumb.dataset.key!;
    if (e.key === "F2") editPeer(peer);
    else if (e.key === "Delete" || e.key === "Backspace") void removePeer(peer);
    else if (e.key === "ContextMenu" || (e.key === "F10" && e.shiftKey)) {
      const at = tile.getBoundingClientRect();
      openContextMenu(peer, tile, at.left + 8, at.bottom - 48, owner);
    } else return;
    e.preventDefault();
  };
  return tile;
}

function renderRecent(recent: Peer[]) {
  const filter = input("filter").value.trim().toLowerCase();
  const digits = filter.replace(/[\s-]/g, "");
  const key = JSON.stringify([recent, recent.map((p) => pictureOf(p.id)?.length), dialing, connecting, filter, online && [...online]]);
  if (key === shownRecent) return; // keep focus while polling
  shownRecent = key;
  closeContextMenu(false);
  const focused = (document.activeElement as HTMLElement | null)?.dataset.key;
  const found = recent.filter(
    (p) =>
      !filter ||
      displayName(p).toLowerCase().includes(filter) ||
      (/^\d+$/.test(digits) && p.label.includes(digits)),
  );
  $("recent").hidden = found.length === 0;
  $("recent-empty").hidden = recent.length > 0;
  $("filter-empty").hidden = !(recent.length > 0 && found.length === 0);
  for (const [list, title, favorite] of [["favourites", "fav-title", true], ["others", "rest-title", false]] as const) {
    const peers = found.filter((p) => p.favorite === favorite);
    $(list).hidden = $(title).hidden = peers.length === 0;
    $(list).replaceChildren(...peers.map(makeTile));
  }
  if (focused) document.querySelector<HTMLElement>(`[data-key="${CSS.escape(focused)}"]`)?.focus();
}

// ------------------------------------------------------------- nearby

interface Nearby {
  address: string;
  number: string | null;
  name: string;
}

/** Counts searches, so that the answer to an abandoned one is dropped. */
let search = 0;

async function findNearby() {
  const mine = ++search;
  $("nearby").hidden = false;
  $("nearby-list").replaceChildren();
  $("nearby-status").textContent = "Looking…";
  let found: Nearby[];
  try {
    found = await invoke<Nearby[]>("find_nearby");
  } catch (error) {
    if (mine === search) $("nearby-status").textContent = String(error);
    return;
  }
  if (mine !== search) return;
  $("nearby-status").textContent = found.length
    ? "Names are what each computer calls itself. Check the number with its owner."
    : "Nobody found. On the other computer, switch on Settings, General, “Let computers on this network find this one”.";
  $("nearby-list").replaceChildren(
    ...found.map((computer) => {
      // By number when there is one: the server says who that is, and a
      // saved number that moved is noticed.
      const target = computer.number ? grouped(computer.number) : computer.address;
      const name = computer.name || "Unnamed computer";
      const who = el("span", "grow");
      const detail = computer.number ? target : shortCode(computer.address);
      who.append(el("span", "who-name clip", name), el("span", "small muted", detail));
      const button = el("button", "btn", "Connect");
      button.type = "button";
      button.setAttribute("aria-label", `Connect to ${name}, ${detail}`);
      button.onclick = () => {
        fillTarget(target, status?.recent.find((p) => p.label !== "" && p.label === computer.number));
        void connect();
      };
      const item = el("li", "line");
      item.append(who, button);
      return item;
    }),
  );
}

function closeNearby() {
  search++;
  $("nearby").hidden = true;
  $("find-nearby").focus();
}

// ---------------------------------------------------------------- views

function showView(view: "computers" | "settings") {
  // What belongs to the last attempt does not follow to another page.
  $<HTMLDetailsElement>("password-box").open = false;
  if (view === "settings" && !connecting) say("");
  $("home").dataset.view = view;
  $("computers").hidden = view !== "computers";
  $("settings").hidden = view !== "settings";
  for (const id of ["computers", "settings"]) {
    if (id === view) $(`tab-${id}`).setAttribute("aria-current", "page");
    else $(`tab-${id}`).removeAttribute("aria-current");
  }
}

function showSection(section: string) {
  $("settings").dataset.section = section;
  document.querySelectorAll<HTMLElement>(".rail-settings [data-section]").forEach((b) => {
    if (b.dataset.section === section) b.setAttribute("aria-current", "page");
    else b.removeAttribute("aria-current");
  });
}

function openSettings(section = "") {
  if (!status) return failed("Settings are not available until the app has started. Press Retry.");
  showSettings();
  showSection(section || (status.mobile ? "general" : "security"));
  showView("settings");
  if (!status.mobile)
    document.querySelector<HTMLElement>(`#settings .sec[data-section="${$("settings").dataset.section}"] h2`)?.focus();
}

async function closeSettings() {
  if ($("home").dataset.view !== "settings" || !(await mayLeaveSettings())) return;
  showView("computers");
  (status?.mobile ? $("tab-computers") : $("open-settings")).focus();
}

// ---------------------------------------------------------------- connecting

let connecting = false;
/** The saved computer whose tile started the attempt, or "" for the form. */
let dialing: string | null = null;
let endedEarly: string | null = null;

function setConnecting(on: boolean, from = "") {
  const hadFocus = document.activeElement as HTMLElement | null;
  connecting = on;
  dialing = on ? from : null;
  $<HTMLButtonElement>("connect").disabled = on;
  $("connect-text").textContent = on ? "Connecting…" : "Connect";
  $("connect-form").classList.toggle("busy", on);
  const cancelHadFocus = hadFocus === $("cancel");
  $("cancel").hidden = !on;
  if (status) renderRecent(status.recent);
  // Keep the keyboard on something usable.
  const gone = hadFocus === $("connect") || hadFocus === $("connect-files") || !!hadFocus?.dataset.key;
  if (on && gone) $("cancel").focus();
  else if (!on && cancelHadFocus && !live) $("connect").focus();
}

/** `ask`: somebody there accepts, and no password is used. */
async function connect(from = "", files = false, ask = false): Promise<void> {
  if (connecting) return;
  takeInvite();
  const typed = input("target").value.trim();
  if (!typed) {
    $("target").focus();
    return say("Enter their number first.", true);
  }
  const found = typedPeers();
  const byName = found.some((p) => p.name.toLowerCase() === typed.toLowerCase());
  if (byName && found.length > 1) return say("More than one saved computer has that name. Pick it below.", true);
  const address = byName ? found[0].label || found[0].id : typed;
  setConnecting(true, from);
  endedEarly = null;
  expectSession();
  say("Connecting…");
  let askInstead = "";
  const onFrame = new Channel<ArrayBuffer>();
  onFrame.onmessage = draw;
  try {
    const { access, peer } = await invoke<{ access: Access; peer: string }>("connect", {
      address,
      password: input("password").value || null,
      code: input("code").value.trim() || null,
      computerCode: input("computer-code").value.trim() || null,
      remember: input("remember").checked,
      ask,
      onFrame,
    });
    input("password").value = "";
    input("code").value = "";
    input("computer-code").value = "";
    say("");
    if (endedEarly !== null) say(endedEarly, true);
    else {
      $<HTMLDetailsElement>("password-box").open = false;
      const saved = status?.recent.find((p) => p.id === peer);
      // A computer connected to for the first time is not in the list yet.
      const label = saved?.label || address.replace(/[\s-]/g, "");
      const number = /^\d{10}$/.test(label) ? grouped(label) : "";
      const name = saved?.name || number || shortCode(peer || address);
      closeContextMenu(false);
      showSession(access, name, peer, saved?.name ? number : "");
      if (files) {
        if (!$("open-files").hidden) openFiles();
        else toast("They did not allow files.");
      }
    }
  } catch (error) {
    say(String(error), String(error) !== "Cancelled.");
    if (!ask && asksInstead(String(error))) askInstead = String(error);
    if (isWarning(String(error))) void confirmThat("Security warning", String(error).replace("Security warning: ", ""), "OK", false);
  } finally {
    showWaiting("");
    dialog("confirm-back").close();
    setConnecting(false);
    void refresh();
  }
  if (!askInstead) return;
  const yes = await confirmThat(
    "Ask them to accept instead?",
    `${askInstead}${/not sent/.test(askInstead) ? "" : " Your password was not sent."} Somebody there can accept instead: a 6-digit code appears here for you to read to them. Only go on if you know who you are calling.`,
    "Ask them",
    false,
  );
  if (yes) await connect(from, files, true);
}

/** The first time: the code read back to us, before anything is opened. */
function askReadBack() {
  showWaiting("");
  input("confirm-back-code").value = "";
  say("", false, "confirm-back-error");
  if (!dialog("confirm-back").open) dialog("confirm-back").showModal();
  input("confirm-back-code").focus();
}

async function sendReadBack() {
  const code = input("confirm-back-code").value;
  if (!/^\d{6}$/.test(code.replace(/[\s-]/g, ""))) return say("Type the 6 digits.", true, "confirm-back-error");
  try {
    if (await invoke<boolean>("confirm_code", { code })) return dialog("confirm-back").close();
    say("That code does not match. Ask them to read it again.", true, "confirm-back-error");
    input("confirm-back-code").select();
  } catch (error) {
    dialog("confirm-back").close();
    say(String(error), true);
  }
}

function cancelReadBack() {
  dialog("confirm-back").close();
  void invoke("disconnect");
}

/** The code the person waiting reads out, large. Nothing hides it. */
function showWaiting(code: string) {
  $("waiting").hidden = !code;
  codeTiles($("waiting-code"), code);
}

// ---------------------------------------------------------------- requests

let requestId: number | null = null;
let requestFrom = "";
let requestName = "";
let requestTrusted = false;
let countdown: number | undefined;
const PERMISSIONS = ["control", "clipboard", "files"] as const;

function closeRequest() {
  requestId = null;
  clearInterval(countdown);
  dialog("request").close();
}

/** Allow stays off until an unknown computer's code has been typed. */
function syncAllow() {
  $<HTMLButtonElement>("allow").disabled = !mayAllow(requestTrusted, input("request-typed").value);
}

function openRequest(id: number, who: Who) {
  const from = who.from;
  requestId = id;
  requestFrom = from;
  requestName = nameOf(who);
  const number = who.number ? grouped(who.number) : "";
  $("request-title").textContent = `${who.name || number || `Computer ${shortCode(from)}`} wants to connect`;
  const detail = who.name && number ? number : "";
  input("req-trust").checked = input("req-unasked").checked = false;
  input("req-trust").disabled = false;
  requestTrusted = status?.trusted.includes(from) ?? false;
  $("req-trust").parentElement!.hidden = requestTrusted;
  $("request-code").hidden = requestTrusted;
  input("request-typed").value = "";
  say("", false, "request-error");
  syncAllow();
  const access = who.remembered ?? status?.access;
  for (const p of PERMISSIONS) input(`req-${p}`).checked = access?.[p] ?? false;
  $("req-remembered").hidden = !who.remembered;
  let left = 45;
  const tick = () => {
    $("request-who").textContent = [detail, `declines by itself in ${left}\u00a0s`].filter(Boolean).join(" · ");
    $("request-bar").style.width = `${(left / 45) * 100}%`;
    // Read out now and then rather than every second.
    if (left === 45 || left === 10) $("request-left").textContent = `Declines by itself in ${left} seconds.`;
    left = Math.max(0, left - 1);
  };
  closeContextMenu(false);
  clearInterval(countdown);
  tick();
  countdown = window.setInterval(tick, 1000);
  if (!dialog("request").open) dialog("request").showModal();
  if (!requestTrusted) input("request-typed").focus();
}

interface Who {
  from: string;
  number: string | null;
  name: string | null;
  /** What it was allowed before, if that is remembered. */
  remembered?: Access | null;
}

/** Their name here and checked number, or failing both the start of their address. */
function nameOf(who: Who) {
  const number = who.number ? grouped(who.number) : "";
  if (who.name) return number ? `${who.name} (${number})` : who.name;
  return number || `Computer ${shortCode(who.from)}`;
}

const chosen = (prefix: string): Access => ({
  control: input(`${prefix}-control`).checked,
  clipboard: input(`${prefix}-clipboard`).checked,
  files: input(`${prefix}-files`).checked,
});

async function answer(allow: boolean) {
  const id = requestId;
  if (id === null) return;
  const access = allow ? chosen("req") : null;
  const unasked = allow && input("req-unasked").checked;
  const trust = allow && (unasked || input("req-trust").checked) ? requestFrom : null;
  const name = requestName;
  const code = input("request-typed").value;
  try {
    await invoke("answer_request", { id, access, trust, unasked, code });
    if (trust) nameTrusted(trust, name);
    if (requestId === id) closeRequest();
  } catch (error) {
    // Still open: a wrong code is corrected here. Gone: say it on the page.
    if (requestId !== id) return say(String(error), true);
    say(String(error), true, "request-error");
    input("request-typed").select();
  }
}

/** Block the computer asking; the request closes by itself. */
async function blockAsking() {
  const id = requestId;
  if (id === null) return;
  try {
    if ((await blockComputer(requestFrom, requestName)) && requestId === id) closeRequest();
  } catch (error) {
    failed(error);
  }
}

// ---------------------------------------------------------------- start

/** What the person viewing may do now, as far as the app itself says. */
let viewerAccess: Access = { control: false, clipboard: false, files: false };
let viewerFrom = "";
let viewerName = "";
/** When the viewer came, or null with nobody viewing. */
let viewingSince: number | null = null;

function showViewerAccess(access: Access) {
  viewerAccess = access;
  for (const p of PERMISSIONS) input(`live-${p}`).checked = access[p];
  $("viewer-can").textContent = describe(access);
}

async function changeViewerAccess() {
  const access = chosen("live");
  try {
    await invoke("set_session_access", { access });
    showViewerAccess(access);
  } catch (error) {
    showViewerAccess(viewerAccess);
    failed(error);
  }
}

function describe(access: Access) {
  const extra = [access.control && "control", access.clipboard && "clipboard", access.files && "files"].filter(Boolean);
  return extra.length ? ` They can use: ${extra.join(", ")}.` : " They can only watch.";
}

window.addEventListener("DOMContentLoaded", () => {
  placeIcons();
  setupSession();
  setupFiles();
  setupChat();
  setupSettings(() => status, refresh);
  setupHistory(() => status, refresh, () => (viewingSince === null ? "" : viewerFrom));
  setLayout(layout);

  $("connect-form").addEventListener("submit", (e) => {
    e.preventDefault();
    void connect();
  });
  $("cancel").onclick = () => invoke("disconnect");
  $("copy-invite").onclick = async () => {
    const s = status;
    if (!s?.number) return;
    try {
      await navigator.clipboard.writeText(inviteText(grouped(s.number), s.computer_code));
    } catch {
      return failed("Could not copy. Send them your number and computer code.");
    }
    $("copy-invite-text").textContent = "Copied";
    setTimeout(() => ($("copy-invite-text").textContent = "Copy invite"), 2000);
  };
  $("copy").onclick = async () => {
    const s = status;
    if (!s) return;
    try {
      await navigator.clipboard.writeText(s.server ? grouped(s.number ?? "") : s.address);
    } catch {
      return failed("Could not copy. Select the number and copy it yourself.");
    }
    copied = true;
    $("copy-text").textContent = "Copied";
    setTimeout(() => {
      copied = false;
      void refresh();
    }, 1500);
  };
  input("accepting").onchange = async () => {
    await invoke("set_accepting", { accepting: input("accepting").checked }).catch(failed);
    await refresh();
  };
  for (const which of ["screen", "input"])
    $(`grant-${which}`).onclick = () => invoke("open_permission_settings", { which }).catch(failed);
  $("find-nearby").onclick = () => void findNearby();
  $("close-nearby").onclick = closeNearby;
  $("problem-settings").onclick = () => openSettings("network");
  $("retry").onclick = async () => {
    const retry = $<HTMLButtonElement>("retry");
    retry.disabled = true;
    retry.textContent = "Checking…";
    await Promise.all([refresh(), new Promise((done) => setTimeout(done, 600))]);
    retry.disabled = false;
    retry.textContent = "Retry";
  };
  $("end-session").onclick = () => invoke("end_session");
  $("block-viewer").onclick = () => void blockComputer(viewerFrom, viewerName).catch(failed);
  $("request-block").onclick = () => void blockAsking();
  $("settings-retry").onclick = () => void refresh();
  for (const p of PERMISSIONS) input(`live-${p}`).onchange = changeViewerAccess;
  input("target").addEventListener("input", () => {
    if (takeInvite()) return say("Invite added. Press Connect.");
    if (input("computer-code").value === invitedCode) input("computer-code").value = "";
    syncRemember();
  });
  input("remember").onchange = async () => {
    const peer = typedPeer();
    if (input("remember").checked || !peer?.has_password) return;
    try {
      await forgetPassword(peer);
      say("Saved password forgotten.");
    } catch (error) {
      failed(error);
    }
  };
  $("forget-password").onclick = async () => {
    if (!renaming) return;
    try {
      await forgetPassword(renaming);
      $("saved-password-text").textContent = "Password forgotten.";
      $("forget-password").hidden = true;
      $("rename-text").focus();
    } catch (error) {
      $("saved-password-text").textContent = String(error);
    }
  };
  $("host-chat").onclick = () => openChat(false);
  $("confirm-back-ok").onclick = () => void sendReadBack();
  $("confirm-back-cancel").onclick = cancelReadBack;
  input("confirm-back-code").onkeydown = (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    void sendReadBack();
  };
  dialog("confirm-back").addEventListener("cancel", (e) => {
    e.preventDefault();
    cancelReadBack();
  });
  $("allow").onclick = () => answer(true);
  input("request-typed").oninput = syncAllow;
  // Only a trusted computer is let in without asking.
  input("req-unasked").onchange = () => {
    const on = input("req-unasked").checked;
    if (on) input("req-trust").checked = true;
    input("req-trust").disabled = on;
  };
  input("request-typed").onkeydown = (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    if (!$<HTMLButtonElement>("allow").disabled) void answer(true);
  };
  $("decline").onclick = () => answer(false);
  dialog("request").addEventListener("cancel", (e) => {
    e.preventDefault(); // Escape declines
    void answer(false);
  });
  $("open-settings").onclick = () => openSettings();
  $("nav-password").onclick = () => openSettings("security");
  $("nav-history").onclick = () => openSettings("history");
  $("close-settings").onclick = () => void closeSettings();
  $("tab-settings").onclick = () => openSettings();
  $("tab-computers").onclick = () => void closeSettings();
  document.querySelectorAll<HTMLElement>(".rail-settings [data-section]").forEach((button) => {
    button.onclick = () => showSection(button.dataset.section!);
  });
  $("connect-files").onclick = () => void connect("", true);
  input("filter").oninput = () => renderRecent(status?.recent ?? []);
  $("view-grid").onclick = () => setLayout("grid");
  $("view-list").onclick = () => setLayout("list");
  $("context-menu").addEventListener("keydown", (e) => {
    if (e.key === "Tab") return closeContextMenu();
    arrowKeys(e, $("context-menu"));
  });
  document.addEventListener("pointerdown", (e) => {
    if (!$("context-menu").contains(e.target as Node)) closeContextMenu(false);
    // What was typed stays; only the panel goes out of the way.
    const box = $<HTMLDetailsElement>("password-box");
    if (!box.contains(e.target as Node)) box.open = false;
  });
  window.addEventListener("resize", () => closeContextMenu(false));
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || live || e.defaultPrevented || document.querySelector("dialog[open]")) return;
    const box = $<HTMLDetailsElement>("password-box");
    if (!$("context-menu").hidden) closeContextMenu();
    else if (box.open) {
      box.open = false;
      box.querySelector("summary")!.focus();
    } else if (!$("chat").hidden) $("close-chat").click();
    else if (input("filter").value) {
      input("filter").value = "";
      renderRecent(status?.recent ?? []);
    } else if ($("home").dataset.view === "settings") void closeSettings();
    else return;
    e.preventDefault();
  });
  $("rename-cancel").onclick = () => dialog("rename").close();
  $("rename-save").onclick = async () => {
    dialog("rename").close();
    if (renaming)
      await invoke("rename_peer", { address: renaming.id, name: input("rename-text").value }).catch(failed);
    await refresh();
  };
  input("rename-text").onkeydown = (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    $("rename-save").click();
  };

  void listen<{ id: number } & Who>("request", (e) => openRequest(e.payload.id, e.payload));
  void listen<number>("request-closed", (e) => e.payload === requestId && closeRequest());
  void listen<string>("waiting", (e) => {
    if (live) return reconnectWaiting(e.payload);
    say("");
    showWaiting(e.payload);
  });
  void listen("confirm-code", () => askReadBack());
  void listen<string | null>("read-back", (e) => {
    $("read-back").hidden = !e.payload;
    codeTiles($("read-back-code"), e.payload ?? "");
  });
  void listen<{ attempt: number; of: number }>("reconnecting", (e) => reconnecting(e.payload.attempt, e.payload.of));
  void listen<{ access: Access }>("reconnected", (e) => reconnected(e.payload.access));
  void listen<string>("clipboard-text", (e) => void takeClipboard(e.payload));
  // The app stays in the background; a session out of sight does not.
  void listen("window-hidden", () => {
    if (!live && !connecting) return;
    void invoke("disconnect");
    if (!live) return;
    showSession(null);
    say("Disconnected because the window was closed.");
  });
  void listen<{ access: Access } & Who>("viewer-joined", (e) => {
    viewerFrom = e.payload.from;
    viewerName = nameOf(e.payload);
    $("viewer-title").textContent = `${viewerName} is viewing your screen`;
    showViewerAccess(e.payload.access);
    viewingSince = Date.now();
    $("viewer-time").textContent = "00:00";
    $("viewing-you").hidden = false;
    chatWith(false, true);
    void loadHistory();
  });
  void listen("viewer-left", () => {
    viewingSince = null;
    $("viewing-you").hidden = true;
    chatWith(false, false);
    void loadHistory();
  });
  void listen<string>("chat", (e) => {
    if (!receiveChat(e.payload, false) && live) toast("The person viewing your screen sent a chat message.");
  });
  void listen<{ t: string }>("remote", (e) => fromRemote(e.payload));
  void listen<string>("host-problem", (e) => say(e.payload, true));
  void listen<string>("session-ended", (e) => {
    if (live) {
      showSession(null);
      say(e.payload);
    } else endedEarly = e.payload;
  });

  setInterval(() => {
    if (viewingSince !== null) $("viewer-time").textContent = duration(viewingSince);
    if (live) tickFps();
    else void refresh();
  }, 1000);
  void refresh().then(() => {
    if (!status?.autodial) return;
    [input("target").value, input("password").value, input("computer-code").value] = status.autodial;
    $<HTMLFormElement>("connect-form").requestSubmit();
  });
});
