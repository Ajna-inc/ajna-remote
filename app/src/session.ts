import { invoke } from "@tauri-apps/api/core";
import { getCurrentWindow } from "@tauri-apps/api/window";
import { chatWith, closeChat, openChat, receiveChat } from "./chat";
import { closeFiles, endFiles, openFiles, stopFiles } from "./files";
import { keepPicture } from "./pictures";
import { recording, startRecording, stopRecording } from "./recorder";
import { $, Access, arrowKeys, confirmThat, duration, el, input, place, say, codeTiles } from "./ui";
import { setupTouch } from "./touch";
import { canDecode, resetVideo, setupVideo } from "./video";
import { chooseSync, syncWanted } from "./sync-choice";

export let live = false;
let frames = 0;
/** When this session began. */
let since = 0;
let fullscreen = false;
/** The saved computer we are connected to, for its tile picture. */
let peer = "";
let pictureTimer: number | undefined;
/** Whether this session has shown a picture yet; the canvas may hold an old one. */
let seen = false;
/** Arrived before the session was on screen. */
let earlyNotice = "";
let earlyAccess: Access | null = null;
/** What they let us do now. */
let allowed: Access = { control: false, clipboard: false, files: false };
/** Looking closer on a phone: how much, and where the picture's corner is. */
let zoom = { scale: 1, x: 0, y: 0 };
const MAX_ZOOM = 5;
/** Their clipboard, waiting for a tap: some phones only let a tap write it. */
let offered = "";

/** What was chosen in this session, to be asked for again after reconnecting. */
let chosen = { quality: 1, screen: 0 };

/** A new attempt: whatever came early from the last one is not about this. */
export function expectSession() {
  earlyNotice = "";
  earlyAccess = null;
}

const isPhone = () => document.body.classList.contains("phone");

function keep() {
  if (seen) keepPicture(peer, screen());
}

const screen = () => $<HTMLCanvasElement>("screen");

/** Once a second: the pictures actually shown in it, and the time so far. */
export function tickFps() {
  $("fps").textContent = `${frames} fps`;
  frames = 0;
  $("session-time").textContent = $("session-time-top").textContent = duration(since);
}

let toastTimer: number | undefined;
export function toast(text: string) {
  $("toast").textContent = text;
  $("toast").hidden = false;
  clearTimeout(toastTimer);
  toastTimer = window.setTimeout(() => ($("toast").hidden = true), Math.max(4000, text.length * 70));
}

function applyZoom() {
  const canvas = screen();
  canvas.style.transform = zoom.scale === 1 ? "" : `translate(${zoom.x}px, ${zoom.y}px) scale(${zoom.scale})`;
}

/** Keep the zoomed picture covering the space it had. */
function settleZoom() {
  const box = $("view-box");
  zoom.x = Math.min(0, Math.max(box.clientWidth * (1 - zoom.scale), zoom.x));
  zoom.y = Math.min(0, Math.max(box.clientHeight * (1 - zoom.scale), zoom.y));
  applyZoom();
}

function resetZoom() {
  zoom = { scale: 1, x: 0, y: 0 };
  applyZoom();
}

const zooming = {
  zoomed: () => zoom.scale > 1,
  /** The point between the fingers stays where it is. */
  pinch(factor: number, about: { clientX: number; clientY: number }) {
    const box = $("view-box").getBoundingClientRect();
    const scale = Math.min(MAX_ZOOM, Math.max(1, zoom.scale * factor));
    const x = about.clientX - box.left;
    const y = about.clientY - box.top;
    zoom = {
      scale,
      x: x - (x - zoom.x) * (scale / zoom.scale),
      y: y - (y - zoom.y) * (scale / zoom.scale),
    };
    settleZoom();
  },
  pan(dx: number, dy: number) {
    zoom.x += dx;
    zoom.y += dy;
    settleZoom();
  },
};

function setOriginalSize(on: boolean) {
  $("view-box").classList.toggle("original", on);
  $("size-fit").setAttribute("aria-pressed", String(!on));
  $("size-original").setAttribute("aria-pressed", String(on));
}

function syncClipboard() {
  if (allowed.clipboard) invoke("set_clipboard_sync", { on: syncWanted(localStorage) }).catch((e) => toast(String(e)));
}

/** Only offer what they allowed; their side enforces it as well. */
function offer(access: Access) {
  const had = allowed;
  allowed = access;
  for (const id of ["keys-menu", "keys", "keyboard", "actions-menu", "action-items"]) $(id).hidden = !access.control;
  for (const id of ["clip-menu", "clip-items"]) $(id).hidden = !access.clipboard;
  $("open-files").hidden = !access.files;
  if (!access.files) {
    // Nothing more can be copied: what was waiting stops.
    if (had.files) stopFiles();
    else closeFiles();
  }
  if (!access.clipboard) $("clip-offer").hidden = true;
  if (!access.control) {
    releaseKeys();
    heldButtons.clear();
    input("typing").blur();
  }
}

export function showSession(access: Access | null, name = "", id = "", number = "") {
  if (live && !access) keep();
  if (!access) {
    stopRecording();
    resetVideo();
    clearTimeout(pictureTimer);
    expectSession();
  }
  peer = id;
  seen = false;
  live = access !== null;
  $("session").hidden = !live;
  $("home").hidden = live;
  setLost(false);
  endFiles();
  closeMenus();
  chatWith(true, live);
  releaseKeys();
  heldButtons.clear();
  resetZoom();
  setOriginalSize(false);
  $("clip-offer").hidden = true;
  if (access) chosen = { quality: 1, screen: 0 };
  if (!access) {
    $("monitors").replaceChildren();
    if (fullscreen) void setFullscreen(false);
    return;
  }
  $("peer-name").textContent = name;
  $("peer-number").textContent = number || "Encrypted, direct";
  since = Date.now();
  $("session-time").textContent = $("session-time-top").textContent = "00:00";
  $("fps").textContent = "";
  showQuality(1);
  // The list of screens may already have arrived.
  $("monitors").hidden = $("monitors").childElementCount < 2;
  offer(earlyAccess ?? access);
  input("clip-sync").checked = syncWanted(localStorage);
  // A phone cannot read its clipboard by itself, so it only receives.
  $("sync-text").textContent = isPhone() ? "Receive their clipboard" : "Sync clipboard";
  $("toast").hidden = true;
  showRecording(false);
  // Once the picture has settled; again when the session ends.
  pictureTimer = window.setTimeout(keep, 4000);
  begin();
  const watching = allowed.control || earlyNotice ? "" : "Watching only. They did not allow control.";
  const chord = navigator.platform.startsWith("Mac") ? "Control+Option+Esc" : "Ctrl+Alt+Esc";
  const release = isPhone() ? "" : `Press ${chord} to move the keyboard to Disconnect.`;
  const hint = [earlyNotice, watching, release].filter(Boolean).join(" ");
  earlyNotice = "";
  if (hint) toast(hint);
  $("screen").setAttribute("aria-label", isPhone() ? "Remote screen" : `Remote screen. ${release}`);
  $("screen").focus();
}

/** What a connection needs told once it is up, the first time or again. */
function begin() {
  // Ask for video if this computer can decode it; otherwise pictures arrive.
  void canDecode().then((yes) => yes && send({ t: "Codec", h264: true }));
  syncClipboard();
}

/** While lost, the last picture stays, dimmed, and nothing else is offered. */
function setLost(lost: boolean) {
  $("session").classList.toggle("lost", lost);
  $("reconnect").hidden = !lost;
}

export function reconnecting(attempt: number, of: number) {
  if (!live) return;
  if ($("reconnect").hidden) {
    releaseKeys();
    heldButtons.clear();
    resetVideo();
    stopFiles();
    closeChat();
    closeMenus();
    $("toast").hidden = true;
    setLost(true);
    $("reconnect-cancel").focus();
  }
  $("reconnect-text").textContent = `Attempt ${attempt} of ${of}`;
  $("reconnect-code").hidden = true;
}

export function reconnectWaiting(code: string) {
  $("reconnect-text").textContent = "Waiting for them to allow you. Read them this code:";
  codeTiles($("reconnect-code"), code);
  $("reconnect-code").hidden = false;
}

export function reconnected(access: Access) {
  if (!live) return;
  setLost(false);
  offer(access);
  begin();
  // The other computer starts afresh; ask for what was chosen before.
  if (chosen.quality !== 1) send({ t: "Quality", level: chosen.quality });
  if (chosen.screen) send({ t: "SelectScreen", index: chosen.screen });
  toast("Connected again.");
  $("screen").focus();
}

export async function takeClipboard(text: string) {
  if (!live) return;
  offered = text;
  try {
    await navigator.clipboard.writeText(text);
    $("clip-offer").hidden = true;
    toast("Their clipboard is now on yours.");
  } catch {
    $("clip-offer").hidden = false;
  }
}

/** A message from the computer being viewed. */
export function fromRemote(message: { t: string; [key: string]: unknown }) {
  if (message.t === "Chat") {
    if (!receiveChat(String(message.text), true)) toast("They sent a chat message. Open Chat to read it.");
  }
  else if (message.t === "Notice") {
    // Before the session is on screen nobody would see it.
    if (live) toast(String(message.text));
    else earlyNotice = [earlyNotice, String(message.text)].filter(Boolean).join(" ");
  } else if (message.t === "Permissions") {
    const access = message.allowed as Access;
    if (!live) return void (earlyAccess = access);
    const clipboardBack = access.clipboard && !allowed.clipboard;
    offer(access);
    if (clipboardBack) syncClipboard();
    const can = [access.control && "control", access.clipboard && "clipboard", access.files && "files"].filter(Boolean);
    toast(can.length ? `They changed what you can use: ${can.join(", ")}.` : "They changed it: you can only watch.");
  } else if (message.t === "Screens") {
    const names = message.names as string[];
    $("monitors").replaceChildren(
      ...names.map((name, i) => {
        const button = el("button", "", String(i + 1));
        button.type = "button";
        button.title = name;
        button.setAttribute("aria-label", `Screen ${i + 1}: ${name}`);
        button.setAttribute("aria-pressed", String(i === (chosen.screen < names.length ? chosen.screen : 0)));
        button.onclick = () => {
          chosen.screen = i;
          send({ t: "SelectScreen", index: i });
          showPressed($("monitors"), button);
          $("screen").focus();
        };
        return button;
      }),
    );
    $("monitors").hidden = names.length < 2;
  }
}

function showPressed(group: HTMLElement, chosen: Element) {
  for (const b of group.querySelectorAll("button")) b.setAttribute("aria-pressed", String(b === chosen));
}

function showQuality(level: number) {
  showPressed($("quality"), $("quality").querySelector(`[data-quality="${level}"]`)!);
}

function showRecording(on: boolean) {
  $("record").classList.toggle("on", on);
  $("record").title = on ? "Stop recording" : "Record this session";
  $("record-text").textContent = on ? "Stop" : "Record";
}

const send = (event: Record<string, unknown>) => {
  if (live) invoke("send_input", { event }).catch(() => {});
};

const narrow = window.matchMedia("(max-width: 720px)");

/** A phone or a narrow window has a short bar of tools: the rest goes into More. */
export function arrange() {
  const compact = isPhone() || narrow.matches;
  document.body.classList.toggle("compact", compact);
  const more = $("more-items");
  if (compact === more.contains($("clip-items"))) return;
  closeMenus();
  // Moved, not restyled, so that Tab goes the way the eye does.
  const order = compact
    ? ["keyboard", "keys-menu", "view-menu", "open-files", "more-menu"]
    : ["show-screen", "open-files", "vr-1", "view-menu", "keys-menu", "clip-menu", "actions-menu", "vr-2",
        "record-home", "chat-slot", "keyboard", "more-menu"];
  $("tools").append(...order.map((id) => $(id)));
  if (compact) {
    more.append($("clip-items"), $("open-chat"), $("record"), $("action-items"));
    $("session").insertBefore($("monitors"), $("disconnect"));
    $("open-chat").className = "mi";
    $("record").className = "mi host-only";
  } else {
    $("clip-menu").querySelector(".pop")!.append($("clip-items"));
    $("actions-menu").querySelector(".pop")!.append($("action-items"));
    $("record-home").append($("record"));
    $("chat-slot").append($("open-chat"));
    $("clip-menu").before($("monitors"));
    $("open-chat").className = "tool";
    $("record").className = "tool host-only";
  }
}

/** Mouse buttons pressed over there, and where the pointer last was. */
const heldButtons = new Set<number>();
let lastPoint = { x: 0, y: 0 };
function releaseButtons() {
  for (const button of heldButtons) send({ t: "InputMouseButton", button, down: false, ...lastPoint });
  heldButtons.clear();
}

const heldKeys = new Set<string>();
function releaseKeys() {
  for (const code of heldKeys) send({ t: "InputKey", code, down: false });
  heldKeys.clear();
}

/** Position within the remote picture, which is letterboxed inside the canvas. */
function point(e: { clientX: number; clientY: number }) {
  const canvas = $<HTMLCanvasElement>("screen");
  const box = canvas.getBoundingClientRect();
  const scale = Math.min(box.width / canvas.width, box.height / canvas.height);
  const w = canvas.width * scale;
  const h = canvas.height * scale;
  const clamp = (v: number) => Math.min(1, Math.max(0, v));
  return {
    x: clamp((e.clientX - box.left - (box.width - w) / 2) / w),
    y: clamp((e.clientY - box.top - (box.height - h) / 2) / h),
  };
}

/** A Mac reports Caps Lock going on as a press and going off as a release, so
 * each is sent as a whole tap. */
function tapsCapsLock(e: KeyboardEvent) {
  if (e.code !== "CapsLock" || !navigator.platform.startsWith("Mac")) return false;
  send({ t: "InputKey", code: e.code, key: e.key, down: true });
  send({ t: "InputKey", code: e.code, key: e.key, down: false });
  return true;
}

function setupInput() {
  const canvas = $<HTMLCanvasElement>("screen");
  // At most one mouse move per animation frame, so moves never queue ahead of keys.
  let pending: { x: number; y: number } | null = null;
  canvas.addEventListener("mousemove", (e) => {
    const first = pending === null;
    pending = point(e);
    if (first)
      requestAnimationFrame(() => {
        if (pending) send({ t: "InputMouseMove", ...pending });
        pending = null;
      });
  });
  const button = (e: MouseEvent, down: boolean) => {
    e.preventDefault();
    canvas.focus();
    lastPoint = point(e);
    if (down) heldButtons.add(e.button);
    else heldButtons.delete(e.button);
    send({ t: "InputMouseButton", button: e.button, down, ...lastPoint });
  };
  canvas.addEventListener("mousedown", (e) => button(e, true));
  canvas.addEventListener("mouseup", (e) => button(e, false));
  // Let go anywhere else (toolbar, outside the window) still lets go over there.
  window.addEventListener("mousemove", (e) => {
    if (heldButtons.size) lastPoint = point(e);
  });
  window.addEventListener("mouseup", (e) => {
    if (!heldButtons.delete(e.button)) return;
    send({ t: "InputMouseButton", button: e.button, down: false, ...point(e) });
  });
  window.addEventListener("blur", releaseButtons);
  canvas.addEventListener("contextmenu", (e) => e.preventDefault());
  canvas.addEventListener(
    "wheel",
    (e) => {
      e.preventDefault();
      send({ t: "InputScroll", dx: e.deltaX, dy: e.deltaY });
    },
    { passive: false },
  );
  canvas.addEventListener("keydown", (e) => {
    e.preventDefault();
    // The one chord kept on this side: the way out for a keyboard.
    if (e.code === "Escape" && e.ctrlKey && e.altKey) {
      releaseKeys();
      $("disconnect").focus();
      return;
    }
    if (tapsCapsLock(e)) return;
    heldKeys.add(e.code);
    send({ t: "InputKey", code: e.code, key: e.key, down: true });
  });
  canvas.addEventListener("keyup", (e) => {
    e.preventDefault();
    if (tapsCapsLock(e)) return;
    heldKeys.delete(e.code);
    send({ t: "InputKey", code: e.code, key: e.key, down: false });
  });
  setupTouch(canvas, input("typing"), point, send, zooming);
  $("keyboard").onclick = () => {
    closeMenus();
    input("typing").focus();
  };
  // A key released while we are not looking would stay stuck over there.
  canvas.addEventListener("blur", releaseKeys);
  window.addEventListener("blur", releaseKeys);
}

async function setFullscreen(on: boolean) {
  fullscreen = on;
  await getCurrentWindow()
    .setFullscreen(on)
    .catch(() => invoke("set_fullscreen", { on }))
    .catch((error) => toast(String(error)));
}

const closeMenus = () => document.querySelectorAll<HTMLDetailsElement>(".menu[open]").forEach((m) => (m.open = false));

async function saveScreenshot() {
  const canvas = $<HTMLCanvasElement>("screen");
  const blob = await new Promise<Blob | null>((done) => canvas.toBlob(done, "image/png"));
  if (!blob) return toast("Nothing to save yet.");
  try {
    const path = await invoke<string>("save_screenshot", {
      data: Array.from(new Uint8Array(await blob.arrayBuffer())),
    });
    toast(`Screenshot saved to ${path}`);
  } catch (error) {
    toast(String(error));
  }
}

async function toggleRecording() {
  if (recording()) {
    stopRecording();
    showRecording(false);
    return toast("Recording saved.");
  }
  try {
    const path = await startRecording(screen(), toast);
    showRecording(true);
    toast(`Recording to ${path}`);
  } catch (error) {
    toast(String(error));
  }
}

export function setupSession() {
  setupVideo(
    () => {
      send({ t: "Codec", h264: false });
      toast("Video could not be shown here. Switched to pictures.");
    },
    () => {
      frames++;
      seen = true;
    },
  );
  setupInput();
  narrow.addEventListener("change", arrange);
  // Turning the phone or resizing the window starts from the whole picture.
  window.addEventListener("resize", resetZoom);
  for (const [id, original] of [["size-fit", false], ["size-original", true]] as const)
    $(id).onclick = () => {
      closeMenus();
      setOriginalSize(original);
      $("screen").focus();
    };
  input("clip-sync").onchange = () => {
    chooseSync(localStorage, input("clip-sync").checked);
    syncClipboard();
  };
  $("clip-copy").onclick = async () => {
    try {
      await navigator.clipboard.writeText(offered);
      $("clip-offer").hidden = true;
      toast("Their clipboard is now on yours.");
    } catch (error) {
      toast(`Could not copy: ${error}`);
    }
  };
  $("clip-dismiss").onclick = () => ($("clip-offer").hidden = true);
  $("reconnect-cancel").onclick = async () => {
    await invoke("disconnect");
    showSession(null);
    say("Disconnected.");
  };
  $("disconnect").onclick = async () => {
    releaseButtons();
    releaseKeys();
    await invoke("disconnect");
    showSession(null);
    say("Disconnected.");
  };
  $("quality").querySelectorAll<HTMLButtonElement>("button").forEach((button) => {
    button.onclick = () => {
      chosen.quality = Number(button.dataset.quality);
      send({ t: "Quality", level: chosen.quality });
      showPressed($("quality"), button);
      closeMenus();
      $("screen").focus();
    };
  });
  document.querySelectorAll<HTMLButtonElement>("[data-keys]").forEach((button) => {
    button.onclick = () => {
      const codes = button.dataset.keys!.split(" ");
      for (const code of codes) send({ t: "InputKey", code, down: true });
      for (const code of codes.reverse()) send({ t: "InputKey", code, down: false });
      closeMenus();
      $("screen").focus();
    };
  });
  const action = (id: string, run: () => unknown) => {
    $(id).onclick = () => {
      closeMenus();
      void run();
    };
  };
  action("clip-send", async () => {
    // Only the page can read a phone's clipboard; a computer reads its own.
    const text = document.body.classList.contains("phone")
      ? await navigator.clipboard.readText().catch(() => null)
      : null;
    await invoke("send_clipboard", { text })
      .then(() => toast("Your clipboard was sent."))
      .catch((e) => toast(String(e)));
  });
  action("clip-get", () => invoke("get_clipboard").catch((e) => toast(String(e))));
  action("shot", saveScreenshot);
  action("record", toggleRecording);
  action("lock", () => send({ t: "Lock" }));
  action("restart", async () => {
    const yes = await confirmThat(
      "Restart their computer?",
      "Unsaved work there may be lost, and this session will end.",
      "Restart computer",
    );
    if (yes) send({ t: "Restart" });
  });
  $("open-files").onclick = () => {
    closeMenus();
    openFiles();
  };
  const backToScreen = () => {
    closeFiles();
    $("screen").focus();
  };
  $("close-files").onclick = backToScreen;
  $("show-screen").onclick = backToScreen;
  action("open-chat", () => openChat(true));
  action("fullscreen", () => setFullscreen(!fullscreen));
  // A menu opens under its button; on a phone it is a sheet placed by the style.
  document.querySelectorAll<HTMLDetailsElement>(".menu").forEach((menu) => {
    const panel = menu.querySelector<HTMLElement>(".pop")!;
    menu.addEventListener("toggle", () => {
      if (!menu.open) return;
      document.querySelectorAll<HTMLDetailsElement>(".menu[open]").forEach((m) => m !== menu && (m.open = false));
      panel.style.left = panel.style.top = "";
      if (document.body.classList.contains("compact")) return;
      const at = menu.querySelector("summary")!.getBoundingClientRect();
      place(panel, at.left, at.bottom + 4);
    });
    panel.addEventListener("keydown", (e) => arrowKeys(e, panel));
  });
  // Escape closes the menu, then the chat, then Files. On the remote screen it is theirs.
  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || e.target === screen() || document.querySelector("dialog[open]")) return;
    const menu = document.querySelector<HTMLDetailsElement>(".menu[open]");
    if (menu) {
      menu.open = false;
      menu.querySelector("summary")!.focus();
    } else if (!$("chat").hidden) closeChat();
    else if (live && !$("files").hidden) backToScreen();
    else return;
    e.preventDefault();
  });
  document.addEventListener("click", (e) => {
    document.querySelectorAll<HTMLDetailsElement>(".menu[open]").forEach((menu) => {
      if (!menu.contains(e.target as Node)) menu.open = false;
    });
  });
}
