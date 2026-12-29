import type { ReactNode } from "react";
import { headline } from "./text.ts";
import type { Progress, Severity } from "./types.ts";

const SIGNS = {
  warning: "M10 2 18.500 17.500H1.500ZM10 7.500v4.500M10 14v1.800",
  question: "M7.700 8a2.300 2.300 0 1 1 3.300 2.200c-.7.300-1 .7-1 1.400M10 13.200v1.700",
};

/** Each state has a sign of its own, so that it can be told without its colour. */
export function Sign({ name, height = 18 }: { name: keyof typeof SIGNS | null; height?: number }) {
  return (
    <svg className="sign" aria-hidden="true" viewBox="0 0 20 20" width={height} height={height}>
      {name === "warning" ? null : (
        <circle cx="10" cy="10" r="8" strokeDasharray={name ? "3.2 2.4" : "1.5 3"} />
      )}
      {name ? <path d={SIGNS[name]} /> : null}
    </svg>
  );
}

/** The sign for a number of findings to check. */
export function signOf(toCheck: number | null): keyof typeof SIGNS | null {
  if (toCheck === null) return null;
  return toCheck ? "warning" : "question";
}

const GLYPHS = {
  arrow: "M4 10h12M11 5l5 5-5 5",
  check: "m3 10.500 4.500 4.500L17 5",
};

export function Glyph({ name }: { name: keyof typeof GLYPHS }) {
  return (
    <svg className={`sign ${name}`} aria-hidden="true" viewBox="0 0 20 20" width="18" height="18">
      <path d={GLYPHS[name]} />
    </svg>
  );
}

/** One to three bars. */
function Bars({ level }: { level: Severity }) {
  const filled = { high: 3, medium: 2, low: 1, info: 0 }[level];
  return (
    <svg aria-hidden="true" viewBox="0 0 18 17" width="16" height="15">
      {[0, 1, 2].map((bar) => (
        <rect
          key={bar}
          x={bar * 6 + 0.5}
          y={11.5 - bar * 4}
          width="4"
          height={4 + bar * 4}
          fill={bar < filled ? "currentColor" : "none"}
        />
      ))}
    </svg>
  );
}

/** The bars and the words. `quiet` leaves the words to screen readers. */
export function SeverityMark({ level, quiet }: { level: Severity; quiet?: boolean }) {
  return (
    <span className={`severity ${level}`}>
      <Bars level={level} />
      <span className={quiet ? "unseen" : undefined}>{level} severity</span>
    </span>
  );
}

/** The bars and one word, for a choice between severities. */
export function SeverityName({ level }: { level: Severity }) {
  return (
    <span className={`severity ${level}`}>
      <Bars level={level} />
      {level}
    </span>
  );
}

export function State({ toCheck }: { toCheck: number | null }) {
  const sign = signOf(toCheck);
  return (
    <strong className={`state ${sign ?? "none"}`}>
      <Sign name={sign} />
      {headline(toCheck)}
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

/** Stands where an answer of the server will be. A quick answer comes before it can be seen. */
export function Loading({ error }: { error: string }) {
  if (error) return <Trouble>{error}</Trouble>;
  return (
    <p className="loading soft" role="status">
      Loading
    </p>
  );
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
