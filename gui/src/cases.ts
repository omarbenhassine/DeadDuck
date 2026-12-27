// Which cases the list shows, and in what order.

import type { CaseRow } from "./types.ts";

export const FILTERS = ["all", "to-check", "nothing", "unfinished"] as const;
export type Filter = (typeof FILTERS)[number];

export const ORDERS = {
  newest: "Newest first",
  most: "Most to check first",
  gaps: "Most gaps first",
  name: "Name",
} as const;
export type Order = keyof typeof ORDERS;

/** A case can have findings to check and still be unfinished, while its slower checks run. */
export function fits(row: CaseRow, filter: Filter): boolean {
  if (filter === "all") return true;
  if (filter === "unfinished") {
    return row.work.phase !== "idle" || row.unfinished || row.to_check === null;
  }
  return filter === "nothing" ? row.to_check === 0 : Boolean(row.to_check);
}

/** Sorts a copy. Cases that are equal in this order stay newest first, as the server sends them. */
export function sorted(rows: readonly CaseRow[], order: Order): CaseRow[] {
  if (order === "most") {
    return rows.toSorted((a, b) => (b.to_check ?? -1) - (a.to_check ?? -1));
  }
  if (order === "gaps") return rows.toSorted((a, b) => b.not_checked - a.not_checked);
  if (order === "name") {
    const names = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
    return rows.toSorted((a, b) => names.compare(a.title, b.title));
  }
  return [...rows];
}
