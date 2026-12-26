import { type FormEvent, useEffect, useRef, useState } from "react";
import { ask } from "./api.ts";
import { Behaviour } from "./Behaviour.tsx";
import { FilePanel } from "./FilePanel.tsx";
import { useAction, useAsk, useMe, useTitle } from "./hooks.ts";
import { People } from "./People.tsx";
import { ProgressBar, SeverityMark, Trouble, working } from "./parts.tsx";
import { Report } from "./Report.tsx";
import { Suggestions } from "./Suggestions.tsx";
import { Addresses, Checks, Findings, LeftOut, Reasons, Related } from "./sections.tsx";
import { caseName, many, moment, printable, RESULTS, size } from "./text.ts";
import { rows } from "./tree.ts";
import type { CaseView, Progress, Severity } from "./types.ts";

const MAX_TREE = 2000;

const TABS = [
  ["", "Why"],
  ["findings", "Findings"],
  ["behaviour", "Behaviour"],
  ["addresses", "Addresses"],
  ["suggestions", "AI suggestions"],
  ["related", "Related cases"],
  ["checks", "Checks"],
  ["report", "Report"],
  ["people", "People"],
] as const;

export function CasePage({ id, rest }: { id: number; rest: string[] }) {
  const me = useMe();
  const { data: view, error, again } = useAsk<CaseView>(`/cases/${id}`);
  const [watching, setWatching] = useState(true);
  const state = useAsk<Progress>(`/cases/${id}/state`, watching ? 1000 : 0);
  const now = state.data ?? view;
  const step = `${now?.work.phase} ${now?.work.done}`;
  const seen = useRef("");
  useTitle(view ? `Case ${caseName(id)}, ${printable(view.case.title, 60)}` : "");

  // The case itself is loaded again only when a check has finished.
  useEffect(() => {
    if (state.data && seen.current && seen.current !== step) again();
    if (state.data) {
      seen.current = step;
      setWatching(state.data.work.phase !== "idle");
    }
  }, [state.data, step, again]);

  if (!view || !now) return error ? <Trouble>{error}</Trouble> : <p role="status">Opening</p>;
  const changed = () => {
    seen.current = "asked"; // so that work that ends before the next look is not missed
    setWatching(true);
    state.again();
  };
  const [tab = "", sha256 = ""] = rest;
  const ran = view.events > 0 || view.detonations.length > 0;
  const hidden = new Set<string>();
  if (!ran) hidden.add("behaviour");
  if (!view.suggestions.length) hidden.add("suggestions");
  if (!me.name) hidden.add("people");
  const [result, meaning] = RESULTS[view.verdict.result];
  return (
    <>
      <p className="soft">
        Case {caseName(id)}, opened {moment(view.case.created)}, {many(view.files.length, "file")}
      </p>
      <h1>{printable(view.case.title, 200)}</h1>
      <Trouble>{error || state.error}</Trouble>
      <section aria-label="Verdict" className={`verdict ${view.verdict.result}`}>
        <div>
          <strong>{result}</strong>
          <p>
            {meaning} Confidence: {view.verdict.confidence}.
          </p>
        </div>
        <Work view={view} now={now} onChange={changed} />
      </section>
      <div className="case">
        <Tree view={view} chosen={tab === "file" ? sha256 : ""} />
        <div className="pane">
          <nav className="tabs" aria-label="Parts of the case">
            {TABS.filter(([name]) => !hidden.has(name)).map(([name, title]) => (
              <a
                key={name}
                href={`#/case/${id}${name && `/${name}`}`}
                aria-current={tab === name ? "page" : undefined}
              >
                {title}
              </a>
            ))}
          </nav>
          <Pane
            view={view}
            tab={tab}
            sha256={sha256}
            place={rest.slice(2)}
            onChange={changed}
            again={again}
          />
        </div>
      </div>
    </>
  );
}

function Pane(props: {
  view: CaseView;
  tab: string;
  sha256: string;
  place: string[];
  onChange: () => void;
  again: () => void;
}) {
  const { view, tab, sha256 } = props;
  if (tab === "findings") return <Findings view={view} />;
  if (tab === "behaviour") {
    const place = [sha256, ...props.place];
    return <Behaviour key={place.join()} view={view} place={place} />;
  }
  if (tab === "addresses") return <Addresses view={view} />;
  if (tab === "suggestions") return <Suggestions view={view} again={props.again} />;
  if (tab === "related") return <Related view={view} />;
  if (tab === "checks") return <Checks view={view} />;
  if (tab === "people") return <People view={view} again={props.again} />;
  if (tab === "report") return <Report view={view} />;
  if (tab === "file")
    return (
      <FilePanel
        key={sha256}
        view={view}
        sha256={sha256}
        place={props.place}
        onChange={props.onChange}
      />
    );
  return <Reasons view={view} />;
}

function Tree({ view, chosen }: { view: CaseView; chosen: string }) {
  const all = rows(view.files);
  const strongest = new Map<string, Severity>();
  for (const level of ["low", "medium", "high"] as const) {
    for (const item of view.findings) if (item.severity === level) strongest.set(item.file, level);
  }
  return (
    <nav className="tree" aria-label="Files of the case">
      <ul>
        {all.slice(0, MAX_TREE).map(({ key, file, place, depth, again }) => (
          <li key={key} style={{ paddingInlineStart: `${Math.min(depth, 10) * 1.1}rem` }}>
            <a
              href={`#/case/${view.case.id}/file/${file.sha256}`}
              aria-current={file.sha256 === chosen ? "true" : undefined}
            >
              <Strongest level={strongest.get(file.sha256)} />
              <span className="name">{printable(place.name, 80) || "no name"}</span>
              <span className="soft">
                {file.type ?? "not identified"}, {size(file.size)}
                {place.how === "decoded" || place.how === "decompiled" ? `, ${place.how}` : ""}
                {again ? ", shown above" : ""}
              </span>
            </a>
          </li>
        ))}
      </ul>
      <LeftOut count={all.length - MAX_TREE} />
    </nav>
  );
}

/** How bad the worst finding in a file is. */
function Strongest({ level }: { level: Severity | undefined }) {
  return level ? <SeverityMark level={level} quiet /> : null;
}

/** What is running, and what the analyst can do about the case. */
function Work(props: { view: CaseView; now: Progress; onChange: () => void }) {
  const { view, now, onChange } = props;
  const [run, { busy, error }] = useAction();
  const [password, setPassword] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const path = `/cases/${view.case.id}`;
  const active = now.work.phase !== "idle";
  const edits = view.access !== "reader";
  const locked = view.verdict.not_checked.some((line) => line.includes("password-protected"));
  const act = (method: string, end: string, data?: unknown) =>
    run(async () => {
      await ask(method, path + end, data);
      onChange();
    });
  const unlock = (event: FormEvent) => {
    event.preventDefault();
    if (password) act("POST", "/scan", { passwords: [password] }).then(() => setPassword(""));
  };
  return (
    <div className="work">
      <p role="status">{printable(working(now), 400)}</p>
      <ProgressBar {...now} />
      {locked && edits && !active ? (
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
        </form>
      ) : null}
      <div className="buttons" hidden={!edits}>
        {active ? (
          <button type="button" disabled={busy} onClick={() => act("POST", "/stop")}>
            Stop
          </button>
        ) : (
          <>
            <button type="button" disabled={busy} onClick={() => act("POST", "/scan", {})}>
              {now.unfinished ? "Continue" : "Check again"}
            </button>
            {view.access === "owner" ? (
              <button type="button" onClick={() => dialog.current?.showModal()}>
                Delete case
              </button>
            ) : null}
          </>
        )}
      </div>
      <Trouble>{error}</Trouble>
      <dialog ref={dialog} aria-labelledby="delete-title">
        <h2 id="delete-title">Delete case {caseName(view.case.id)} for good?</h2>
        <p>Its samples, findings and notes go too. Files that another case has are kept.</p>
        <div className="buttons">
          <button
            type="button"
            className="danger"
            disabled={busy}
            onClick={() =>
              run(async () => {
                await ask("DELETE", path);
                location.hash = "#/";
              }).finally(() => dialog.current?.close())
            }
          >
            Delete case
          </button>
          <button type="button" onClick={() => dialog.current?.close()}>
            Keep it
          </button>
        </div>
      </dialog>
    </div>
  );
}
