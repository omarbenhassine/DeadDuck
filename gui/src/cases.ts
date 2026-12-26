// Which cases the list shows, and in what order.

import type { CaseRow, Result } from "./types.ts";

export type Filter = "all" | Result | "unfinished";
export const FILTERS: readonly Filter[] = [
  "all",
  "malicious",
  "suspicious",
  "unknown",
  "no-threat-found",
  "unfinished",
];

export const ORDERS = {
  newest: "Newest first",
  worst: "Worst verdict first",
  gaps: "Most gaps first",
  name: "Name",
} as const;
export type Order = keyof typeof ORDERS;

const WORST: readonly (Result | null)[] = [
  "malicious",
  "suspicious",
  "unknown",
  "no-threat-found",
  null,
];

/** A case can have a verdict and still be unfinished, while its slower checks run. */
export function fits(row: CaseRow, filter: Filter): boolean {
  if (filter === "all") return true;
  if (filter === "unfinished") {
    return row.work.phase !== "idle" || row.unfinished || row.verdict === null;
  }
  return row.verdict === filter;
}

/** Sorts a copy. Cases that are equal in this order stay newest first, as the server sends them. */
export function sorted(rows: readonly CaseRow[], order: Order): CaseRow[] {
  if (order === "worst") {
    return rows.toSorted((a, b) => WORST.indexOf(a.verdict) - WORST.indexOf(b.verdict));
  }
  if (order === "gaps") return rows.toSorted((a, b) => b.not_checked - a.not_checked);
  if (order === "name") {
    const names = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
    return rows.toSorted((a, b) => names.compare(a.title, b.title));
  }
  return [...rows];
}
