import { expect, test } from "vitest";
import {
  encodingOf,
  excerpt,
  excerptStart,
  hexRows,
  looksLikeText,
  pageStart,
  placeOf,
  readable,
  textParts,
} from "../src/bytes.ts";

const bytes = (text: string) => new TextEncoder().encode(text);
const wide = (text: string) => new Uint8Array(Buffer.from(text, "utf16le"));

test("rows of hex mark exactly the evidence", () => {
  const rows = hexRows(bytes("0123456789abcdefEVIL\n"), 0x100, { start: 0x10e, length: 4 });
  expect(rows.map((row) => row.offset)).toEqual(["00000100", "00000110"]);
  const marked = rows.flatMap((row) => row.cells.filter((cell) => cell.marked));
  expect(marked.map((cell) => cell.letter).join("")).toBe("efEV");
  expect(rows[1]?.cells.at(-1)).toEqual({ byte: "0a", letter: ".", marked: false });
});

test("the encoding is guessed from the start of the file", () => {
  expect(encodingOf(bytes("Grüße 🦆"))).toBe("utf-8");
  expect(encodingOf(bytes("Grüße").subarray(0, 3))).toBe("utf-8"); // cut inside a letter
  expect(encodingOf(new Uint8Array([0x47, 0x72, 0xfc, 0x20]))).toBe("windows-1252");
  expect(encodingOf(wide("\ufeffa"))).toBe("utf-16le");
  expect(encodingOf(wide("without a mark"))).toBe("utf-16le");
  expect(encodingOf(new Uint8Array())).toBe("utf-8");
});

test("programs are not taken for text", () => {
  expect(looksLikeText(new Uint8Array([0x4d, 0x5a, 0x90, 0, 3, 0, 0, 0]))).toBe(false);
  expect(looksLikeText(bytes("a line\r\n\tanother"))).toBe(true);
  expect(looksLikeText(wide("a line"))).toBe(true);
});

test("text is split around the evidence", () => {
  expect(textParts(bytes("aébEVILc"), 100, { start: 104, length: 4 }, "utf-8")).toEqual([
    "aéb",
    "EVIL",
    "c",
  ]);
  expect(textParts(wide("abc"), 0, { start: 2, length: 2 }, "utf-16le")).toEqual(["a", "b", "c"]);
  expect(textParts(bytes("abc"), 0, { start: 50, length: 5 }, "utf-8")).toEqual(["abc", "", ""]);
  expect(textParts(bytes("abc"), 10, { start: 0, length: 5 }, "utf-8")).toEqual(["", "", "abc"]);
});

test("invisible letters are spelled out, and lines stay", () => {
  expect(readable("a\r\nb\t\u202e\u0000\r")).toBe("a\nb\t\\u{202e}\\u{0}\\u{d}");
});

test("places", () => {
  expect(pageStart(0, 4096, 10)).toBe(0);
  expect(pageStart(10_000, 4096, 20_000)).toBe(9488);
  expect(pageStart(99_999, 4096, 20)).toBe(16);
  expect([placeOf("0x400"), placeOf(" 12 "), placeOf("x"), placeOf("-1")]).toEqual([
    1024,
    12,
    undefined,
    undefined,
  ]);
});

test("an excerpt does not begin with the rest of a letter", () => {
  const text = "é".repeat(20);
  const cut = excerpt(bytes(text).subarray(1), 1, { start: 6, length: 2 });
  expect([cut.start, cut.encoding]).toEqual([2, "utf-8"]);
  expect(textParts(cut.data, cut.start, cut.mark, "utf-8")).toEqual(["éé", "é", "é".repeat(16)]);
});

test("evidence in letters of two bytes reads as text wherever it begins", () => {
  const text = "powershell -w hidden";
  const swapped = (some: Uint8Array) => new Uint8Array(Buffer.from(some).swap16());
  for (const [encoding, turn] of [
    ["utf-16le", (some: Uint8Array) => some],
    ["utf-16be", swapped],
  ] as const) {
    for (const before of [0, 1, 2, 3]) {
      const junk = new Uint8Array(before).fill(7);
      const data = [...junk, ...turn(wide(`cmd ${text} end`)), 1, 2, 3, 4, ...new Uint8Array(99)];
      const mark = { start: 64 + before + 8, length: text.length * 2 };
      const cut = excerpt(new Uint8Array(data), 64, mark);
      expect(cut.encoding).toBe(encoding);
      expect(textParts(cut.data, cut.start, mark, encoding)).toEqual(["cmd ", text, " end"]);
    }
  }
});

test("an excerpt of a program stays as bytes", () => {
  const data = new Uint8Array([0x80, 0, 1, 2, 3, 4, 5, 6]);
  expect(excerpt(data, 16, { start: 18, length: 1 })).toMatchObject({ start: 16, data });
  expect(excerpt(data, 16, { start: 18, length: 1 }).encoding).toBeUndefined();
  expect([excerptStart(10), excerptStart(1000)]).toEqual([0, 944]);
});
