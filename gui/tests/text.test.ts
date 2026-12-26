import { describe, expect, test } from "vitest";
import { packed } from "../src/api.ts";
import { claim, defanged, printable, size } from "../src/text.ts";
import { nameOf, rows } from "../src/tree.ts";
import type { SampleFile } from "../src/types.ts";

describe("printable", () => {
  test("spells out what could hide or reorder text", () => {
    expect(printable("a\u202egpj.exe\n\u0000 b")).toBe("a\\u{202e}gpj.exe\\u{a}\\u{0} b");
    expect(printable("\u00a0\u200b\ud800")).toBe("\\u{a0}\\u{200b}\\u{d800}");
  });
  test("keeps the letters of every language", () => {
    expect(printable("Счёт 請求書 🦆")).toBe("Счёт 請求書 🦆");
  });
  test("cuts long text", () => {
    expect(printable("x".repeat(500), 10)).toBe(`${"x".repeat(9)}…`);
    expect(printable("x".repeat(10), 10)).toBe("x".repeat(10));
  });
});

test("addresses cannot be opened by accident", () => {
  expect(defanged("url", "HTTPS://a.example.com/b.html")).toBe("hxxps://a[.]example[.]com/b.html");
  expect(defanged("url", "a.example")).toBe("a.example");
  expect(defanged("email", "me@a.example")).toBe("me[@]a[.]example");
  expect(defanged("path", "C:\\a.exe")).toBe("C:\\a.exe");
});

test("sizes and claims are short", () => {
  expect([size(0), size(1023), size(1536), size(5 * 1024 ** 3)]).toEqual([
    "0 bytes",
    "1023 bytes",
    "1.5 KB",
    "5.0 GB",
  ]);
  expect(claim({ claim: "Hides [core/hides]", origin: "rule" })).toBe("Hides");
  expect(claim({ claim: "Hides [x]", origin: "plugin" })).toBe("Hides [x]");
});

function file(sha256: string, ...parents: (string | null)[]): SampleFile {
  const found = parents.map((parent) => ({ name: `${sha256}-name`, parent, how: null }));
  return { sha256, size: 1, type: null, found };
}

test("the tree shows each file where it was found, and opens it once", () => {
  const files = [file("a", null), file("b", "a"), file("c", "b", "a"), file("d", "c")];
  expect(rows(files).map((row) => [row.file.sha256, row.depth, row.again])).toEqual([
    ["a", 0, false],
    ["b", 1, false],
    ["c", 2, false],
    ["d", 3, false],
    ["c", 1, true],
  ]);
  expect(nameOf(files, "b")).toBe("b-name");
  expect(nameOf(files, "missing-file-hash")).toBe("missing-file");
});

test("a file inside itself does not hang the page", () => {
  expect(rows([file("a", null, "a")]).length).toBe(2);
});

test("an upload is a line of JSON and then the files", async () => {
  const files = [new File(["one"], "a\nb.txt"), new File([""], "empty")];
  const [head = "", rest] = (await packed(files, { quick: true }).text()).split("\n");
  expect(JSON.parse(head)).toEqual({
    files: [
      { name: "a\nb.txt", size: 3 },
      { name: "empty", size: 0 },
    ],
    quick: true,
  });
  expect(rest).toBe("one");
});
