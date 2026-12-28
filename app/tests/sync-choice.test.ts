import assert from "node:assert/strict";
import { test } from "node:test";
import { chooseSync, syncWanted } from "../src/sync-choice.ts";

function storage(start: Record<string, string> = {}) {
  const items = new Map(Object.entries(start));
  return {
    getItem: (key: string) => items.get(key) ?? null,
    setItem: (key: string, value: string) => void items.set(key, value),
    removeItem: (key: string) => void items.delete(key),
  };
}

test("clipboard sync is off until the person switches it on", () => {
  assert.equal(syncWanted(storage()), false);
});

test("settings from before, where it was never chosen or was switched off, stay off", () => {
  assert.equal(syncWanted(storage({ unrelated: "1" })), false);
  assert.equal(syncWanted(storage({ "clipboard-sync-off": "1" })), false);
});

test("the choice is remembered both ways", () => {
  const saved = storage();
  chooseSync(saved, true);
  assert.equal(syncWanted(saved), true);
  chooseSync(saved, false);
  assert.equal(syncWanted(saved), false);
});
