import { test } from "node:test";
import assert from "node:assert/strict";
import { inviteText, readInvite } from "../src/invite.ts";

test("an invite gives back the number and code, and nothing else passes for one", () => {
  const code = "k7mq-a2xd-4hfa-6pwe-3tnc";
  const both = { number: "4820197365", code };
  assert.deepEqual(readInvite(inviteText("482 019 7365", code)), both);
  assert.deepEqual(readInvite(`Here you go: ${inviteText("482-019-7365", code.toUpperCase())}`), both);
  for (const other of ["482 019 7365", "Mum's laptop", code, `call 98 ${inviteText("482 019 7365", code)}`])
    assert.equal(readInvite(other), null, other);
});
