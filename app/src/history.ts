// Who has connected to this computer, and who is refused. Everything about the
// other computer is shown as text, never as markup.
import { invoke } from "@tauri-apps/api/core";
import { nameTrusted, tell, trustedName } from "./settings";
import { $, Access, confirmThat, el, grouped, shortCode, when } from "./ui";
import type { Status } from "./main";

export interface Visit {
  id: number;
  address: string;
  number: string | null;
  name: string | null;
  /** Unix seconds. */
  started: number;
  ended: number | null;
  allowed: Access;
  how: "accepted" | "password" | "unasked";
}

const HOW = {
  accepted: "Allowed by you",
  password: "Signed in with the password",
  unasked: "Trusted, let in without asking",
};

let current: () => Status | null;
let reload: () => Promise<void>;
/** The address of whoever is viewing now, or "". */
let viewing: () => string;
let visits: Visit[] = [];

const computer = (address: string, name: string | null, number: string | null) =>
  name || trustedName(address) || (number ? grouped(number) : `Computer ${shortCode(address)}`);

/** Ask, then refuse this computer from now on. True once it is blocked. */
export async function blockComputer(address: string, name: string) {
  const yes = await confirmThat(
    `Block ${name}?`,
    "It is disconnected if it is connected, refused from now on without asking you, and taken off your trusted computers. You can unblock it in Settings, under Security.",
    "Block",
  );
  if (!yes) return false;
  await invoke("block_computer", { address });
  nameTrusted(address, name); // so that the list of blocked computers can say who it was
  await reload();
  return true;
}

async function unblock(address: string) {
  tell("");
  try {
    await invoke("unblock_computer", { address });
    await reload();
    tell("Unblocked.");
  } catch (error) {
    tell(String(error), true);
  }
}

function button(text: string, label: string, key: string, run: () => unknown) {
  const node = el("button", "btn", text);
  node.type = "button";
  node.dataset.focus = key;
  node.setAttribute("aria-label", label);
  node.onclick = () => void run();
  return node;
}

/** Redraw a list without losing the keyboard's place in it. */
export function keepFocus(list: HTMLElement, nodes: Node[]) {
  const held = document.activeElement as HTMLElement | null;
  const key = list.contains(held) ? held?.dataset.focus : undefined;
  list.replaceChildren(...nodes);
  if (key) list.querySelector<HTMLElement>(`[data-focus="${CSS.escape(key)}"]`)?.focus();
}

let shownBlocked = "";
export function renderBlocked() {
  const blocked = current()?.blocked ?? [];
  const key = JSON.stringify([blocked, current()?.recent.map((p) => p.name)]);
  if (key !== shownBlocked) {
    shownBlocked = key;
    $("blocked-empty").hidden = blocked.length > 0;
    keepFocus(
      $("blocked"),
      blocked.map((b) => {
        const name = computer(b.address, b.name, b.number);
        const who = el("span", "grow");
        const detail = [b.number ? grouped(b.number) : shortCode(b.address), `blocked ${whenExactly(b.since)}`];
        who.append(el("span", "who-name", name), el("span", "small muted", detail.join(" · ")));
        const item = el("li", "line");
        item.append(who, button("Unblock", `Unblock ${name}`, b.address, () => unblock(b.address)));
        return item;
      }),
    );
  }
  renderHistory();
}

function whenExactly(seconds: number) {
  const day = when(seconds);
  if (!day || day.startsWith("Today")) return day;
  return `${day} ${new Date(seconds * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" })}`;
}

function lasted(visit: Visit, live: boolean) {
  if (visit.ended === null) return live ? "Connected now" : "End not recorded";
  const minutes = Math.floor(Math.max(0, visit.ended - visit.started) / 60);
  if (!minutes) return "Under a minute";
  return minutes < 60 ? `${minutes} min` : `${Math.floor(minutes / 60)} h ${minutes % 60} min`;
}

let shownHistory = "";
function renderHistory() {
  const blocked = new Set(current()?.blocked.map((b) => b.address));
  // Newest first, so the first one of theirs still open is the session now.
  const now = visits.find((v) => v.address === viewing() && v.ended === null)?.id;
  const key = JSON.stringify([visits, [...blocked], now, current()?.recent.map((p) => p.name)]);
  if (key === shownHistory) return;
  shownHistory = key;
  $("history-empty").hidden = visits.length > 0 || !$("history-error").hidden;
  $("history").hidden = visits.length === 0;
  $<HTMLButtonElement>("clear-history").disabled = visits.length === 0 && $("history-error").hidden;
  keepFocus(
    $("history"),
    visits.map((v) => {
      const name = computer(v.address, v.name, v.number);
      const number = v.number ? grouped(v.number) : shortCode(v.address);
      const could = [v.allowed.control && "control", v.allowed.clipboard && "clipboard", v.allowed.files && "files"]
        .filter(Boolean)
        .join(", ");
      const who = el("span", "grow");
      who.append(
        el("span", "who-name", name),
        el("span", "small muted", [name === number ? "" : number, whenExactly(v.started), lasted(v, v.id === now)].filter(Boolean).join(" · ")),
        el(
          "span",
          "small muted",
          `${HOW[v.how]} · ${could ? `could use ${could}` : "could only watch"}`,
        ),
      );
      const item = el("li", "line");
      item.append(who);
      if (blocked.has(v.address)) item.append(el("span", "small muted", "Blocked"));
      else
        item.append(
          button("Block…", `Block ${name}`, String(v.id), async () => {
            tell("");
            try {
              if (await blockComputer(v.address, name)) tell("Blocked.");
            } catch (error) {
              tell(String(error), true);
            }
          }),
        );
      return item;
    }),
  );
}

export async function loadHistory() {
  if (current()?.mobile) return; // phones accept no connections
  try {
    visits = await invoke<Visit[]>("connection_history");
    $("history-error").hidden = true;
  } catch (error) {
    visits = [];
    $("history-error").textContent = String(error);
    $("history-error").hidden = false;
  }
  shownHistory = "";
  renderHistory();
}

export function setupHistory(status: () => Status | null, refresh: () => Promise<void>, viewer: () => string) {
  current = status;
  reload = refresh;
  viewing = viewer;
  $("clear-history").onclick = async () => {
    const yes = await confirmThat(
      "Clear the history?",
      "The list of who has connected to this computer is erased. Blocked and trusted computers stay as they are.",
      "Clear",
    );
    if (!yes) return;
    tell("");
    try {
      await invoke("clear_history");
      tell("History cleared.");
    } catch (error) {
      tell(String(error), true);
    }
    await loadHistory();
  };
}
