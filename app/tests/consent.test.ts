import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { asksInstead, isWarning, mayAllow } from "../src/consent.ts";

test("Allow waits for six digits unless the computer is trusted", () => {
  for (const typed of ["", "12345", "1234567", "abcdef", "12 34a6"]) assert.equal(mayAllow(false, typed), false, typed);
  for (const typed of ["123456", "123 456", " 123-456 "]) assert.equal(mayAllow(false, typed), true, typed);
  assert.equal(mayAllow(true, ""), true);
});

test("only an unproven or refused password offers asking a person", () => {
  const rust = readFileSync(new URL("../src-tauri/src/viewer.rs", import.meta.url), "utf8");
  for (const name of ["PASSWORD_OFF", "UNPROVEN"]) {
    const text = rust.match(new RegExp(`const ${name}: &str =\\s*"([^"]*)"`))?.[1];
    assert.ok(text, name);
    assert.equal(asksInstead(text), true, name);
  }
  for (const other of ["Wrong password.", "Cancelled.", "The request was not accepted."])
    assert.equal(asksInstead(other), false, other);
});

test("a first password use without the computer code offers asking instead", () => {
  const rust = readFileSync(new URL("../src-tauri/src/client.rs", import.meta.url), "utf8");
  const text = (name: string) =>
    rust.match(new RegExp(`const ${name}: &str =\\s*"([^"]*)"`))?.[1].replace(/\\\n\s*/g, "") ?? "";
  assert.equal(asksInstead(text("NEEDS_COMPUTER_CODE")), true);
  assert.equal(isWarning(text("NEEDS_COMPUTER_CODE")), false);
  for (const name of ["MOVED", "CHANGED", "WRONG_COMPUTER_CODE"]) assert.equal(isWarning(text(name)), true, name);
});
