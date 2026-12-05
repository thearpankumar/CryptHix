import { strict as assert } from "node:assert";
import { test } from "node:test";

import { sanitize } from "../src/text";

test("controls, zero-width, direction and invisible characters are replaced", () => {
  const hidden = ["\u0000", "\u001b", "\u007f", "\u009b", "­", "؜", "᠎", "​", "‌", "‍", "‎", "‏", " ", " ", "‪", "‮", "⁠", "⁤", "⁦", "⁩", "﻿"];
  for (const ch of hidden) assert.equal(sanitize(`a${ch}b`), "a?b", JSON.stringify(ch));
  assert.equal(sanitize("src/a b.rs é中"), "src/a b.rs é中");
});

test("a cut is by code point and never splits a pair", () => {
  const text = "\u{1f600}".repeat(10);
  assert.equal(sanitize(text, 4), "\u{1f600}\u{1f600}\u{1f600}…");
  assert.equal(sanitize("abc", 3), "abc");
  assert.equal(sanitize(5), "5");
});
