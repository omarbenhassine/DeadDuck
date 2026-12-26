import { describe, expect, test } from "vitest";
import { FILTERS, fits, sorted } from "../src/cases.ts";
import type { CaseRow } from "../src/types.ts";

function row(id: number, change: Partial<CaseRow>): CaseRow {
  return {
    id,
    title: `file ${id}`,
    created: "2026-12-26T10:00:00Z",
    verdict: "unknown",
    confidence: "low",
    not_checked: 0,
    files: 1,
    unfinished: false,
    work: { phase: "idle", done: 0, left: 0, plugin: "", error: "" },
    ...change,
  };
}

const ROWS = [
  row(5, { title: "b10.exe", verdict: null, confidence: null, unfinished: true }),
  row(4, { title: "B2.exe", verdict: "no-threat-found", not_checked: 2 }),
  row(3, { title: "a.exe", verdict: "malicious" }),
  row(2, { title: "c.exe", verdict: "suspicious", not_checked: 5 }),
  row(1, { title: "a.exe", verdict: "malicious", not_checked: 2 }),
];
const ids = (rows: CaseRow[]) => rows.map((one) => one.id);

describe("the order of cases", () => {
  test("puts the worst first, and the newest first among equals", () => {
    expect(ids(sorted(ROWS, "worst"))).toEqual([3, 1, 2, 4, 5]);
    expect(ids(sorted(ROWS, "gaps"))).toEqual([2, 4, 1, 5, 3]);
    expect(ids(sorted(ROWS, "newest"))).toEqual([5, 4, 3, 2, 1]);
  });
  test("reads numbers in names as numbers, whatever the case of letters", () => {
    expect(ids(sorted(ROWS, "name"))).toEqual([3, 1, 4, 5, 2]);
  });
  test("leaves the list itself alone", () => {
    sorted(ROWS, "worst");
    expect(ids(ROWS)).toEqual([5, 4, 3, 2, 1]);
  });
});

describe("the filters", () => {
  test("show every case somewhere besides under all", () => {
    for (const one of ROWS) {
      expect(FILTERS.slice(1).some((filter) => fits(one, filter))).toBe(true);
    }
  });
  test("list a case under its verdict and as unfinished while slower checks run", () => {
    const busy = row(9, {
      verdict: "malicious",
      work: { phase: "slow", done: 1, left: 2, plugin: "", error: "" },
    });
    expect(FILTERS.filter((filter) => fits(busy, filter))).toEqual([
      "all",
      "malicious",
      "unfinished",
    ]);
  });
});
