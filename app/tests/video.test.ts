import assert from "node:assert/strict";
import { test } from "node:test";
import { draw, setupVideo } from "../src/video.ts";

/** A JPEG message of the given width, as the host sends it. */
function picture(width: number) {
  const message = new ArrayBuffer(14);
  const view = new DataView(message);
  view.setUint16(8, width);
  view.setUint16(10, 10);
  view.setUint8(12, 1);
  return message;
}

test(
  "the newest picture is shown even if it arrives while another is decoding",
  async () => {
    const canvas = { width: 0, height: 0, getContext: () => ({ drawImage() {} }) };
    const decoding: (() => void)[] = [];
    Object.assign(globalThis, {
      window: globalThis,
      document: { getElementById: () => canvas },
      createImageBitmap: () => new Promise((done) => decoding.push(() => done({ close() {} }))),
    });
    setupVideo(() => {}, () => {});
    // The screen changes twice and then stays still: nothing else will be sent.
    const all = [draw(picture(100)), draw(picture(200))];
    while (decoding.length) {
      decoding.shift()!();
      await new Promise((done) => setTimeout(done, 0));
    }
    await Promise.all(all);
    assert.equal(canvas.width, 200);
  },
);
