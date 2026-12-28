import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";

// The app's sources as the bundler reads them, with the app's commands recorded.
const calls: string[] = [];
Object.assign(globalThis, { calls });
registerHooks({
  resolve(specifier, context, next) {
    if (specifier === "@tauri-apps/api/core")
      return {
        url: "data:text/javascript,export const invoke = async (name) => { globalThis.calls.push(name); };",
        shortCircuit: true,
      };
    return next(specifier === "./ui" ? "./ui.ts" : specifier, context);
  },
});

/** Enough of an element for the chat panel. */
function element() {
  const listeners: Record<string, (e: unknown) => unknown> = {};
  return {
    hidden: true,
    value: "",
    textContent: "",
    className: "",
    listeners,
    classList: { add() {}, remove() {}, toggle() {} },
    setAttribute() {},
    append() {},
    scrollIntoView() {},
    replaceChildren() {},
    focus() {},
    contains: () => false,
    addEventListener(name: string, run: (e: unknown) => unknown) {
      listeners[name] = run;
    },
  };
}

test(
  "a reply goes to the computer being viewed, even after my own viewer writes",
  async () => {
    const elements = new Map<string, ReturnType<typeof element>>();
    const byId = (id: string) => elements.get(id) ?? elements.set(id, element()).get(id)!;
    Object.assign(globalThis, {
      document: { getElementById: byId, createElement: element, activeElement: null },
    });
    const chat = await import("../src/chat.ts");
    chat.setupChat();
    chat.openChat(true); // chatting with the computer I am viewing
    chat.receiveChat("hello", false); // someone viewing mine writes
    byId("chat-text").value = "my reply to the computer I am viewing";
    await byId("chat-form").listeners.submit({ preventDefault() {} });
    assert.deepEqual(calls, ["send_input"]);
  },
);
