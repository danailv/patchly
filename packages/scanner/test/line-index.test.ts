import { expect, it } from "vitest";
import { LineIndex } from "../src/line-index.ts";

it.each([
  ["first character", "abc", 0, 1, 1],
  ["after LF", "a\nbc", 3, 2, 2],
  ["after CRLF", "a\r\nbc", 3, 2, 1],
  ["the newline itself belongs to its line", "ab\nc", 2, 1, 3],
  ["empty lines", "\n\n\nx", 3, 4, 1],
  ["characters outside the basic plane count as two", "😀x", 2, 1, 3],
  ["end of text", "a\n", 2, 2, 1],
])("%s", (_name, text, offset, line, column) => {
  expect(new LineIndex(text).position(offset)).toEqual({ line, column });
});
