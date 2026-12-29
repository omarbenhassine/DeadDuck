import { useEffect, useRef, useState } from "react";
import { Behaviour } from "./Behaviour.tsx";
import { Checks, Live } from "./Checks.tsx";
import { Email, emailOf } from "./Email.tsx";
import { FilePanel } from "./FilePanel.tsx";
import { useAsk, useMe, useTitle } from "./hooks.ts";
import { isUnsaved, useDraft } from "./notes.ts";
import { People } from "./People.tsx";
import { SeverityMark, Trouble } from "./parts.tsx";
import { Reasons } from "./Reasons.tsx";
import { Report } from "./Report.tsx";
import { Suggestions } from "./Suggestions.tsx";
import { early, Summary } from "./Summary.tsx";
import { Addresses, Findings, LeftOut, Related } from "./sections.tsx";
import { caseName, printable, size } from "./text.ts";
import { rows } from "./tree.ts";
import type { CaseView, Progress, Severity } from "./types.ts";

const MAX_TREE = 2000;

const TABS = [
  ["", "To check"],
  ["findings", "Findings"],
  ["behaviour", "Behaviour"],
  ["addresses", "Addresses"],
  ["suggestions", "AI suggestions"],
  ["related", "Related cases"],
  ["checks", "Checks"],
  ["report", "Report"],
  ["people", "People"],
] as const;

function stepOf({ work }: Progress): string {
  return `${work.phase} ${work.done}`;
}

export function CasePage({ id, rest }: { id: number; rest: string[] }) {
  const me = useMe();
  const draft = useDraft(id);
  const { data: view, error, again } = useAsk<CaseView>(`/cases/${id}`);
  const [watching, setWatching] = useState(true);
  const state = useAsk<Progress>(`/cases/${id}/state`, watching ? 1000 : 0);
  const now = state.data ?? view;
  const seen = useRef("");
  useTitle(view ? `Case ${caseName(id)}, ${printable(view.case.title, 60)}` : "");

  // The case itself is loaded again only when a check has finished.
  useEffect(() => {
    if (!state.data || !view) return;
    const step = stepOf(state.data);
    if ((seen.current || stepOf(view)) !== step) again();
    seen.current = step;
    setWatching(state.data.work.phase !== "idle");
  }, [state.data, view, again]);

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
  const counts: Record<string, number> = {
    findings: view.findings.length,
    addresses: view.indicators.length,
    suggestions: view.suggestions.length,
  };
  return (
    <>
      <Trouble>{error || state.error}</Trouble>
      <Summary view={view} now={now} full={!tab} onChange={changed} />
      <nav className="tabs" aria-label="Parts of the case">
        {TABS.filter(([name]) => !hidden.has(name)).map(([name, title]) => (
          <a
            key={name}
            href={`#/case/${id}${name && `/${name}`}`}
            aria-current={tab === name ? "page" : undefined}
          >
            {title}
            {counts[name] ? <span className="soft"> {counts[name]}</span> : null}
            {name === "report" && draft && isUnsaved(draft) ? (
              <span className="soft"> not saved</span>
            ) : null}
          </a>
        ))}
      </nav>
      <div className="case">
        <Tree view={view} chosen={tab === "file" ? sha256 : ""} />
        <div className="pane">
          <Pane
            view={view}
            now={now}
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
  now: Progress;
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
  if (tab === "checks") return <Checks view={view} now={props.now} />;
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
  if (early(view, props.now)) return <Live view={view} now={props.now} />;
  const email = emailOf(view);
  return (
    <>
      {email ? <Email view={view} sha256={email} /> : null}
      <Reasons view={view} />
    </>
  );
}

function Tree({ view, chosen }: { view: CaseView; chosen: string }) {
  const all = rows(view.files);
  const strongest = new Map<string, Severity>();
  for (const level of ["low", "medium", "high"] as const) {
    for (const item of view.findings) if (item.severity === level) strongest.set(item.file, level);
  }
  return (
    <nav className="tree" aria-label="Files of the case">
      <h2>Files, from outside in</h2>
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
