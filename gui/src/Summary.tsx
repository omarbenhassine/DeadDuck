import { type FormEvent, type ReactNode, useRef, useState } from "react";
import { ask } from "./api.ts";
import { useAction } from "./hooks.ts";
import { Glyph, ProgressBar, Sign, Trouble, working } from "./parts.tsx";
import { caseName, many, moment, printable, RESULTS } from "./text.ts";
import type { CaseView, Progress } from "./types.ts";

interface Props {
  view: CaseView;
  now: Progress;
  full: boolean; // or only a line, above the parts that need the room
  onChange: () => void;
}

/** Before the quick checks are done, "unknown" only means that DeadDuck has just begun. */
export function early(view: CaseView, now: Progress): boolean {
  const { phase } = now.work;
  return (phase === "waiting" || phase === "quick") && view.verdict.result === "unknown";
}

/** What the case is, what DeadDuck thinks of it, how sure that is, and what to do next. */
export function Summary({ view, now, full, onChange }: Props) {
  const [run, { busy, error }] = useAction();
  const path = `/cases/${view.case.id}`;
  const active = now.work.phase !== "idle";
  const edits = view.access !== "reader";
  const start = (data: unknown = {}) =>
    run(async () => {
      await ask("POST", `${path}/scan`, data);
      onChange();
    });
  const stop = () =>
    run(async () => {
      await ask("POST", `${path}/stop`);
      onChange();
    });
  const doing = printable(working(now), 400);
  return (
    <>
      <div className="heading">
        <div>
          <p className="meta">
            <a href="#/">All cases</a>
            <span>Case {caseName(view.case.id)}</span>
            <span>Opened {moment(view.case.created)}</span>
            <span>{many(view.files.length, "file")}</span>
          </p>
          <h1>{printable(view.case.title, 200)}</h1>
        </div>
        <div className="buttons" hidden={!edits}>
          {active ? (
            <button type="button" disabled={busy} onClick={stop}>
              Stop
            </button>
          ) : (
            <>
              <button type="button" disabled={busy} onClick={() => start()}>
                {now.unfinished ? "Continue" : "Check again"}
              </button>
              {view.access === "owner" ? <Delete view={view} /> : null}
            </>
          )}
        </div>
      </div>
      <Trouble>{error}</Trouble>
      <section aria-label="Verdict">
        <div className={doing ? "doing" : undefined}>
          <p role="status">{doing}</p>
          <ProgressBar {...now} />
        </div>
        {early(view, now) ? (
          <div className="early">
            <Sign result={null} height={40} />
            <p>
              <strong>No verdict yet</strong>
              <span className="soft">You can leave this page. The checks go on.</span>
            </p>
          </div>
        ) : full ? (
          <div className="strip">
            <Word view={view} />
            <Sure view={view} />
            <section className="panel">
              <h2>What to do next</h2>
              <Next view={view} active={active} busy={busy} start={start} />
            </section>
          </div>
        ) : (
          <div className="slim">
            <strong className={`tone ${view.verdict.result}`}>
              <Sign result={view.verdict.result} />
              {RESULTS[view.verdict.result][0]}
            </strong>
            <span className="confidence">{view.verdict.confidence} confidence</span>
            <Gaps view={view} />
          </div>
        )}
      </section>
    </>
  );
}

function Word({ view }: { view: CaseView }) {
  const { result } = view.verdict;
  const [word, meaning] = RESULTS[result];
  return (
    <div className={`verdict tone ${result}`}>
      <Sign result={result} height={46} />
      <p>
        <strong>{word}</strong>
        <span>{meaning}</span>
      </p>
    </div>
  );
}

function Sure({ view }: { view: CaseView }) {
  const { confidence, reasons_for, reasons_against } = view.verdict;
  const against = reasons_against.length;
  const filled = ["low", "medium", "high"].indexOf(confidence);
  return (
    <section className="panel">
      <h2>How sure is that?</h2>
      <p className="sure">
        <span className="meter" aria-hidden="true">
          {[0, 1, 2].map((part) => (
            <span key={part} className={part <= filled ? "filled" : undefined} />
          ))}
        </span>
        <strong className="confidence">{confidence} confidence</strong>
      </p>
      <p>
        {reasons_for.length
          ? `${many(reasons_for.length, "finding counts", "findings count")} as a reason.`
          : "No finding was strong enough to count as a reason."}
        {reasons_for.length || against
          ? ` ${against ? many(against, "speaks", "speak") : "Nothing speaks"} against it.`
          : ""}
      </p>
      <Gaps view={view} />
    </section>
  );
}

function Gaps({ view }: { view: CaseView }) {
  const count = view.verdict.not_checked.length;
  return count ? (
    <p className="gaps-short some">
      <Sign result="suspicious" height={16} />
      {many(count, "gap")} in the checks
    </p>
  ) : (
    <p className="gaps-short">
      <Glyph name="check" />
      Every check that applies ran to the end.
    </p>
  );
}

/** The one thing that helps most now. It holds the main button of the page. */
function Next(props: {
  view: CaseView;
  active: boolean;
  busy: boolean;
  start: (data?: unknown) => Promise<void>;
}) {
  const { view, active, busy, start } = props;
  const { next, not_checked, reasons_for } = view.verdict;
  const [password, setPassword] = useState("");
  const edits = view.access !== "reader";
  const home = `#/case/${view.case.id}`;
  const first = view.files.find((file) => file.found.some((place) => place.parent === null));
  const locked = not_checked.some((line) => line.includes("password-protected"));
  const say = (title: string, more?: ReactNode, action?: ReactNode) => (
    <>
      <p>
        <strong>{title}</strong>
      </p>
      {more ? <p className="soft">{more}</p> : null}
      {action}
    </>
  );
  if (locked && !active) {
    if (!edits)
      return say("Ask for the password", "Somebody who may change this case can enter it.");
    const unlock = (event: FormEvent) => {
      event.preventDefault();
      if (password) start({ passwords: [password] }).then(() => setPassword(""));
    };
    return say(
      "Give the password of the locked file",
      "It is often in the message that the file came with.",
      <form onSubmit={unlock}>
        <label>
          Password for the locked file
          <input
            type="text"
            autoComplete="off"
            spellCheck={false}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </label>
        <button type="submit" className="main" disabled={busy || !password}>
          Open it
        </button>
      </form>,
    );
  }
  const again = (label: string) =>
    edits ? (
      <button type="button" className="main" disabled={busy} onClick={() => start()}>
        {label}
      </button>
    ) : null;
  if (next === "read") {
    const them = reasons_for.length === 1 ? "the reason against its" : "the reasons against their";
    return say(
      `Check ${them} evidence, then write the report`,
      active ? "The slower checks may still add to this." : undefined,
      <a className="main" href={`${home}/report`}>
        Write the report
        <Glyph name="arrow" />
      </a>,
    );
  }
  if (active) return say("Wait for the checks to finish", "They can still change the verdict.");
  if (next === "continue") {
    return say(
      "Finish the checks",
      "What has not run yet can still change the verdict.",
      again("Continue the checks"),
    );
  }
  if (next === "retry") {
    return say(
      "Run the failed checks again",
      <>
        If they fail again, <a href="#/computer">see what is wrong</a>.
      </>,
      again("Run them again"),
    );
  }
  if (next === "limits") {
    return say(
      "Raise the limits of this case",
      <>
        Some files were left out. The terminal shows how:{" "}
        <code>deadduck resume {caseName(view.case.id)} --help</code>
      </>,
    );
  }
  if (next === "manual") {
    return say(
      "Look at the files yourself",
      "No detailed check exists for some of them. They are listed below.",
      first ? (
        <a className="main" href={`${home}/file/${first.sha256}`}>
          Open the first file
          <Glyph name="arrow" />
        </a>
      ) : null,
    );
  }
  return say(
    "Nothing more to check here",
    "If you still doubt the file, look at its bytes or run it in your sandbox. New malware can pass every check.",
  );
}

function Delete({ view }: { view: CaseView }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [run, { busy, error }] = useAction();
  const remove = () =>
    run(async () => {
      await ask("DELETE", `/cases/${view.case.id}`);
      location.hash = "#/";
    });
  return (
    <>
      <button type="button" className="quiet" onClick={() => dialog.current?.showModal()}>
        Delete case
      </button>
      <dialog ref={dialog} aria-labelledby="delete-title">
        <h2 id="delete-title">Delete case {caseName(view.case.id)} for good?</h2>
        <p>Its samples, findings and notes go too. Files that another case has are kept.</p>
        <Trouble>{error}</Trouble>
        <div className="buttons">
          <button type="button" className="danger" disabled={busy} onClick={remove}>
            Delete case
          </button>
          <button type="button" onClick={() => dialog.current?.close()}>
            Keep it
          </button>
        </div>
      </dialog>
    </>
  );
}
