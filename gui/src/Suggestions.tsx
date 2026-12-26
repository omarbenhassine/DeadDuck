import { Fragment } from "react";
import { ask } from "./api.ts";
import { useAction } from "./hooks.ts";
import { Sign, Trouble } from "./parts.tsx";
import { evidenceLink } from "./sections.tsx";
import { printable } from "./text.ts";
import type { CaseView, Suggestion } from "./types.ts";

const STATES = {
  waiting: "AI suggestion, unconfirmed",
  accepted: "AI suggestion, accepted",
  dismissed: "AI suggestion, dismissed",
} as const;

/** What an AI claims about the case, always marked as that. */
export function Suggestions({ view, again }: { view: CaseView; again: () => void }) {
  const [run, { busy, error }] = useAction();
  const judge = (item: Suggestion, state: Suggestion["state"]) =>
    run(async () => {
      await ask("PUT", `/cases/${view.case.id}/suggestions/${item.id}`, { state });
      again();
    });
  return (
    <section>
      <h2>AI suggestions</h2>
      <p className="remark">
        <Sign result="unknown" />
        <span>
          DeadDuck checked that the evidence exists, and not that the claim follows from it.{" "}
          <strong>None of these counts for the verdict.</strong>
        </span>
      </p>
      <Trouble>{error}</Trouble>
      <ul className="suggestions">
        {view.suggestions.map((item) => (
          <li key={item.id} className={item.state}>
            <strong>
              <Sign result="unknown" />
              {STATES[item.state]}
            </strong>
            <p>{printable(item.claim, 1000)}</p>
            <p className="soft">
              Rests on <Cites view={view} cites={item.cites} />, from {printable(item.source, 80)}
            </p>
            <div className="buttons" hidden={view.access === "reader"}>
              {item.state === "waiting" ? (
                <>
                  <button type="button" disabled={busy} onClick={() => judge(item, "accepted")}>
                    Accept
                  </button>
                  <button type="button" disabled={busy} onClick={() => judge(item, "dismissed")}>
                    Dismiss
                  </button>
                </>
              ) : (
                <button type="button" disabled={busy} onClick={() => judge(item, "waiting")}>
                  Undo
                </button>
              )}
            </div>
          </li>
        ))}
      </ul>
    </section>
  );
}

/** The findings and events that a claim rests on. Findings lead to their evidence. */
function Cites({ view, cites }: { view: CaseView; cites: string[] }) {
  return cites.map((cite, place) => {
    const finding = view.findings.find((item) => `F-${item.id}` === cite);
    return (
      <Fragment key={cite}>
        {place ? ", " : ""}
        {finding ? <a href={evidenceLink(view, finding)}>{cite}</a> : printable(cite, 40)}
      </Fragment>
    );
  });
}
