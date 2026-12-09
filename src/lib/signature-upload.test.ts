import assert from "node:assert/strict";
import test from "node:test";

import { removePaperBackground } from "./signature-upload.ts";

function image(width: number, height: number, ink: [number, number][]) {
  const data = new Uint8ClampedArray(width * height * 4).fill(255);

  for (const [x, y] of ink) {
    const offset = (y * width + x) * 4;

    data[offset] = 20;
    data[offset + 1] = 20;
    data[offset + 2] = 30;
  }

  return data;
}

test("white paper becomes transparent and the ink is boxed", () => {
  const data = image(10, 6, [
    [2, 1],
    [7, 4],
  ]);
  const bounds = removePaperBackground(data, 10, 6);

  assert.deepEqual(bounds, { height: 4, width: 6, x: 2, y: 1 });
  assert.equal(data[3], 0);
  assert.equal(data[(1 * 10 + 2) * 4 + 3], 255);
});

test("a blank image has no signature", () => {
  assert.equal(removePaperBackground(image(4, 4, []), 4, 4), null);
});

test("light grey fades rather than cutting off", () => {
  const data = new Uint8ClampedArray([192, 192, 192, 255]);

  removePaperBackground(data, 1, 1);
  assert.ok(data[3] > 0 && data[3] < 255);
});

test("an already transparent PNG stays transparent", () => {
  const data = new Uint8ClampedArray([0, 0, 0, 0, 0, 0, 0, 255]);

  assert.deepEqual(removePaperBackground(data, 2, 1), {
    height: 1,
    width: 1,
    x: 1,
    y: 0,
  });
});
