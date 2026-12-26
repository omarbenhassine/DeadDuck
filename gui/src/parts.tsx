import type { ReactNode } from "react";
import { RESULTS } from "./text.ts";
import type { Progress, Result } from "./types.ts";

export function Verdict({ result }: { result: Result | null }) {
  return (
    <strong className={`verdict-word ${result ?? "none"}`}>
      {result ? RESULTS[result][0] : "No verdict yet"}
    </strong>
  );
}

export function Trouble({ children }: { children: ReactNode }) {
  return children ? (
    <p className="trouble" role="alert">
      {children}
    </p>
  ) : null;
}

/** What is going on with a case, in words. */
export function working({ work, unfinished }: Progress): string {
  if (work.phase === "waiting") return "Waiting for its turn";
  if (work.phase !== "idle") {
    const what = work.phase === "quick" ? "Quick checks" : "Slower checks";
    return work.done ? `${what}: ${work.done} done, ${work.left} left` : `${what} are starting`;
  }
  if (work.error) return work.error;
  return unfinished ? "Not finished" : "";
}

export function ProgressBar({ work }: Progress) {
  if (work.phase !== "quick" && work.phase !== "slow") return null;
  const all = work.done + work.left;
  return (
    <progress
      aria-label="Checks that are done"
      max={all || 1}
      value={all ? work.done : undefined}
    />
  );
}
