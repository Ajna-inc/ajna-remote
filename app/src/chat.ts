import { invoke } from "@tauri-apps/api/core";
import { $, el, input } from "./ui";

// Two conversations can run at once: with the computer we are viewing ("theirs")
// and with whoever is viewing ours ("mine"). Each has its own list and draft,
// and a message arriving in one never moves where the other's reply goes.

/** Which conversation is shown: true for the computer we are viewing. */
let asViewer = false;
const active = { theirs: false, mine: false };
const drafts = { theirs: "", mine: "" };
type Side = keyof typeof active;
const sideOf = (viewer: boolean): Side => (viewer ? "theirs" : "mine");
const button = (viewer: boolean) => $(viewer ? "open-chat" : "host-chat");

/** A session or a viewer began or ended. */
export function chatWith(viewer: boolean, on: boolean) {
  const side = sideOf(viewer);
  active[side] = on;
  drafts[side] = "";
  $(`chat-log-${side}`).replaceChildren();
  $(`chat-${side}`).classList.remove("unread");
  button(viewer).classList.remove("unread");
  if (asViewer === viewer) {
    $("chat").hidden = true;
    $("chat-error").hidden = true;
    input("chat-text").value = "";
  }
  $("chat-tabs").hidden = !(active.theirs && active.mine);
}

function show(viewer: boolean) {
  if (viewer !== asViewer) {
    drafts[sideOf(asViewer)] = input("chat-text").value;
    input("chat-text").value = drafts[sideOf(viewer)];
    $("chat-error").hidden = true;
    asViewer = viewer;
  }
  for (const side of ["theirs", "mine"] as const) {
    $(`chat-log-${side}`).hidden = side !== sideOf(viewer);
    $(`chat-${side}`).setAttribute("aria-pressed", String(side === sideOf(viewer)));
  }
  $(`chat-${sideOf(viewer)}`).classList.remove("unread");
  button(viewer).classList.remove("unread");
}

function addChat(text: string, mine: boolean, viewer: boolean) {
  const item = el("li", mine ? "mine-message" : "their-message", text);
  item.setAttribute("aria-label", `${mine ? "You" : "Them"}: ${text}`);
  $(`chat-log-${sideOf(viewer)}`).append(item);
  item.scrollIntoView({ block: "nearest" });
}

export function openChat(viewer: boolean, focus = true) {
  show(viewer);
  // Docked beside the picture in a session, floating otherwise.
  if ($("chat").hidden || focus) $(viewer ? "stage" : "chat-home").append($("chat"));
  $("chat").hidden = false;
  if (focus) input("chat-text").focus();
}

/** A message arrived: show it, or mark the button. Returns false if it could
 * not be shown, so that the caller can say that it came. */
export function receiveChat(text: string, viewer: boolean) {
  addChat(text, false, viewer);
  if (!$("chat").hidden) {
    if (asViewer === viewer) return true;
  } else if (!viewer && !active.theirs) {
    openChat(false, false); // never take the keyboard from what they are doing
    return true;
  }
  button(viewer).classList.add("unread");
  $(`chat-${sideOf(viewer)}`).classList.add("unread");
  // While viewing, the one button there leads to both.
  if (!viewer && active.theirs) $("open-chat").classList.add("unread");
  return false;
}

export function closeChat() {
  const hadFocus = $("chat").contains(document.activeElement);
  $("chat").hidden = true;
  if (hadFocus) button(asViewer).focus();
}

export function setupChat() {
  $("close-chat").onclick = closeChat;
  $("chat-theirs").onclick = () => openChat(true);
  $("chat-mine").onclick = () => {
    show(false);
    input("chat-text").focus();
  };
  $("chat-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    const text = input("chat-text").value.trim();
    if (!text) return;
    const viewer = asViewer;
    $("chat-error").hidden = true;
    try {
      if (viewer) await invoke("send_input", { event: { t: "Chat", text } });
      else await invoke("send_chat", { text });
      addChat(text, true, viewer);
      if (viewer === asViewer) input("chat-text").value = "";
      else drafts[sideOf(viewer)] = "";
    } catch (error) {
      // The text stays in the box, ready to send again.
      $("chat-error").textContent = `Not sent: ${error}`;
      $("chat-error").hidden = false;
    }
  });
}
