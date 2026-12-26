import type { ReactNode } from "react";
import { Wordmark } from "./Wordmark.tsx";

/** The page that somebody sees before they are let in. */
export function Front({ children }: { children: ReactNode }) {
  return (
    <div className="front">
      <div className="poster">
        <img src="/duck-full.webp" alt="" width="520" height="267" />
        <Wordmark />
        <p>Malware analysis tool</p>
      </div>
      <main>{children}</main>
    </div>
  );
}
