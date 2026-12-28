// The settings page. Every change applies as it is made; what failed is said,
// and the control goes back to what is true.
import { invoke } from "@tauri-apps/api/core";
import { keepFocus, loadHistory, renderBlocked } from "./history";
import { picturesOn, setPictures } from "./pictures";
import { $, Access, confirmThat, el, grouped, input, say, shortCode } from "./ui";
import type { Status } from "./main";

const PERMISSIONS = ["control", "clipboard", "files"] as const;
const TRUSTED_NAME = "trusted-name:";
const PERMISSION_NAMES = { control: "Control", clipboard: "Clipboard", files: "Files" };

let current: () => Status | null;
let reload: () => Promise<void>;
/** Password access was switched on before there was a password. */
let wantsUnattended = false;

/** Remember what a computer was called when it was trusted. */
export const nameTrusted = (address: string, name: string) => localStorage.setItem(TRUSTED_NAME + address, name);

/** Our own name for it, then the one it had when trusted. */
export function trustedName(address: string) {
  const peer = current()?.recent.find((p) => p.id === address);
  return peer?.name || (peer?.label ? grouped(peer.label) : localStorage.getItem(TRUSTED_NAME + address));
}

export const tell = (text: string, error = false) => say(text, error, "settings-message");

export function showSettings() {
  const s = current();
  if (!s) return;
  void loadHistory();
  input("unattended").checked = s.unattended;
  $("password-state").textContent = s.has_password
    ? `Set. At least ${s.min_password_len} characters`
    : `Not set. At least ${s.min_password_len} characters`;
  $("change-password").textContent = s.has_password ? "Change" : "Set";
  for (const p of PERMISSIONS) input(`def-${p}`).checked = s.access[p];
  input("two-factor").checked = s.two_factor;
  input("only-trusted").checked = s.only_trusted;
  input("discoverable").checked = s.discoverable;
  input("pictures").checked = picturesOn();
  input("show-online").checked = s.show_online;
  $("autostart-row").hidden = !s.autostart_supported;
  input("autostart").checked = s.autostart;
  if (document.activeElement !== $("server")) input("server").value = s.server;
  renderLists();
}

/** The lists that change without anything on this page being touched. */
export function renderLists() {
  const s = current();
  if (!s) return;
  showTrusted(s);
  renderBlocked();
}

function passwordForm(open: boolean) {
  $("password-form").hidden = !open;
  $("change-password").setAttribute("aria-expanded", String(open));
  input("new-password").value = "";
  if (open) input("new-password").focus();
  else wantsUnattended = false;
}

/** Make one change, then show what is now true. */
async function apply(run: () => Promise<unknown>, done = "Saved.") {
  tell("");
  try {
    await run();
    await reload();
    showSettings();
    tell(done);
    return true;
  } catch (error) {
    await reload();
    showSettings();
    tell(String(error), true);
    return false;
  }
}

let shownTrusted = "";
function showTrusted(s: Status) {
  const key = JSON.stringify([s.trusted, s.unasked, s.remembered, s.access, s.trusted.map(trustedName)]);
  if (key === shownTrusted) return;
  shownTrusted = key;
  $("trusted-empty").hidden = s.trusted.length > 0;
  keepFocus(
    $("trusted"),
    s.trusted.map((address) => {
      const item = el("li", "line stack");
      const name = trustedName(address) || "";
      const called = name || shortCode(address);
      const who = el("span", "grow");
      who.append(el("span", "who-name", name || "Unnamed computer"), el("code", "small muted", shortCode(address)));
      const remove = el("button", "btn quiet", "Remove");
      remove.type = "button";
      remove.dataset.focus = `${address} remove`;
      remove.setAttribute("aria-label", `Remove ${called} from trusted computers`);
      remove.onclick = async () => {
        const yes = await confirmThat(`Stop trusting ${called}?`, "It is taken off your trusted computers.", "Remove");
        if (!yes) return;
        const onlyTrusted = current()?.only_trusted ?? false;
        if (await apply(() => invoke("set_trust", { onlyTrusted, forget: [address] }), "Removed."))
          localStorage.removeItem(TRUSTED_NAME + address);
      };
      const top = el("div", "row");
      top.append(who, remove);
      item.append(top, unaskedFor(s, address, called), rememberedFor(s, address, called));
      return item;
    }),
  );
}

/** Whether one trusted computer comes in with nobody here. */
function unaskedFor(s: Status, address: string, called: string) {
  const row = el("label", "row");
  const text = el("span", "grow");
  text.append(
    el("span", "", "Connect without asking"),
    el("span", "small muted", "No click, password or code. Anyone using that computer can get in."),
  );
  const box = el("input");
  box.type = "checkbox";
  box.setAttribute("role", "switch");
  box.setAttribute("aria-label", `Let ${called} connect without asking`);
  box.checked = s.unasked.includes(address);
  box.dataset.focus = `${address} unasked`;
  box.onchange = () => {
    const on = box.checked;
    void apply(async () => {
      shownTrusted = ""; // what failed to save must not stay switched
      await invoke("set_unasked", { address, on });
    }, on ? unattendedSaved() : "Saved.");
  };
  row.append(text, box);
  return row;
}

/** What is still missing for this computer to be reached after a restart. */
const unattendedSaved = () => {
  const s = current();
  return s?.autostart_supported && !s.autostart
    ? "Saved. Also switch on “Start when I log in”, or a restart makes this computer unreachable."
    : "Saved.";
};

/** What one trusted computer is given: its own choice, or else the default. */
function rememberedFor(s: Status, address: string, called: string) {
  const own = s.remembered[address];
  const given = own ?? s.access;
  const group = el("div", "row chips");
  group.setAttribute("role", "group");
  group.setAttribute("aria-label", `What ${called} is given`);
  const boxes = PERMISSIONS.map((p) => {
    const chip = el("label", "chip");
    const box = el("input");
    box.type = "checkbox";
    box.checked = given[p];
    box.dataset.focus = `${address} ${p}`;
    box.dataset.permission = p;
    box.setAttribute("aria-label", `${PERMISSION_NAMES[p]} for ${called}`);
    chip.append(box, el("span", "", PERMISSION_NAMES[p]));
    group.append(chip);
    return box;
  });
  const save = (access: Access | null) =>
    apply(async () => {
      shownTrusted = ""; // what failed to save must not stay ticked
      await invoke("set_remembered_access", { address, access });
    });
  for (const box of boxes)
    box.onchange = () =>
      void save(Object.fromEntries(boxes.map((b) => [b.dataset.permission, b.checked])) as unknown as Access);
  if (own) {
    const reset = el("button", "btn quiet", "Use the default");
    reset.type = "button";
    reset.dataset.focus = `${address} reset`;
    reset.setAttribute("aria-label", `Use the default permissions for ${called}`);
    reset.onclick = () => void save(null);
    group.append(reset);
  } else group.append(el("span", "small muted", "Default"));
  return group;
}

const secretShown = () => !$("two-factor-box").hidden;

function hideSecret() {
  $("two-factor-box").hidden = true;
  $("two-factor-secret").textContent = "";
}

/** Before leaving the page: the authenticator key is shown only once. */
export async function mayLeaveSettings() {
  if (secretShown()) {
    const yes = await confirmThat(
      "Leave without the key?",
      "The key for your authenticator app is not shown again.",
      "Leave",
    );
    if (!yes) return false;
  }
  hideSecret();
  passwordForm(false);
  tell("");
  return true;
}

export function setupSettings(status: () => Status | null, refresh: () => Promise<void>) {
  current = status;
  reload = refresh;

  input("unattended").onchange = () => {
    const on = input("unattended").checked;
    if (on && !current()?.has_password) {
      input("unattended").checked = false;
      passwordForm(true);
      wantsUnattended = true;
      return tell("Set a password first.", true);
    }
    void apply(() => invoke("set_unattended", { enabled: on, password: null }), on ? unattendedSaved() : "Saved.");
  };
  $("change-password").onclick = () => passwordForm($("password-form").hidden);
  $("password-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const password = input("new-password").value;
    if (!password) return tell("Type a password first.", true);
    const enabled = wantsUnattended || !!current()?.unattended;
    tell("");
    try {
      await invoke("set_unattended", { enabled, password });
    } catch (error) {
      // What was typed stays, to be corrected.
      return tell(String(error), true);
    }
    passwordForm(false);
    await reload();
    showSettings();
    tell(enabled ? unattendedSaved().replace("Saved.", "Password saved.") : "Password saved.");
    $("change-password").focus();
  });
  for (const p of PERMISSIONS)
    input(`def-${p}`).onchange = () => {
      const access = Object.fromEntries(PERMISSIONS.map((q) => [q, input(`def-${q}`).checked])) as unknown as Access;
      void apply(() => invoke("set_access", { access }));
    };
  input("two-factor").onchange = async () => {
    const on = input("two-factor").checked;
    let secret: string | null = null;
    const ok = await apply(async () => (secret = await invoke<string | null>("set_two_factor", { on })));
    if (!ok) return;
    if (!secret) return hideSecret();
    const key = (secret as string).match(/.{1,4}/g)!.join(" ");
    $("two-factor-secret").textContent = `Add this key to your authenticator app now. It is not shown again: ${key}`;
    $("two-factor-box").hidden = false;
    tell("Saved. Add the key below before you leave this page.");
    $("two-factor-box").scrollIntoView({ block: "nearest" });
  };
  $("two-factor-done").onclick = () => {
    hideSecret();
    tell("Saved.");
    $("two-factor").focus();
  };
  input("only-trusted").onchange = () => {
    const onlyTrusted = input("only-trusted").checked;
    void apply(() => invoke("set_trust", { onlyTrusted, forget: [] }));
  };
  input("discoverable").onchange = () =>
    void apply(() => invoke("set_discoverable", { on: input("discoverable").checked }));
  input("pictures").onchange = () => void apply(async () => setPictures(input("pictures").checked));
  input("show-online").onchange = () =>
    void apply(() => invoke("set_show_online", { on: input("show-online").checked }));
  input("autostart").onchange = () =>
    void apply(() => invoke("set_autostart", { enabled: input("autostart").checked }));
  const server = () => {
    const value = input("server").value.trim();
    if (value === current()?.server) return;
    void apply(() => invoke("set_server", { server: value }), "Server saved.");
  };
  input("server").onchange = server;
  $("server-form").addEventListener("submit", (e) => {
    e.preventDefault();
    server();
  });
}
