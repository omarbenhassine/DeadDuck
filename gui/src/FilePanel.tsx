import { useState } from "react";
import { bytes, save } from "./api.ts";
import { readable } from "./bytes.ts";
import { Code } from "./Code.tsx";
import { useAction, useAsk } from "./hooks.ts";
import { Loading, Trouble } from "./parts.tsx";
import { FindingList } from "./sections.tsx";
import { printable, size } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, SampleFile } from "./types.ts";
import { Viewer } from "./Viewer.tsx";

const MAX_FACTS = 200_000;

export function FilePanel(props: {
  view: CaseView;
  sha256: string;
  place: string[];
  onChange: () => void;
}) {
  const { view, sha256, place } = props;
  const [run, { busy, error }] = useAction();
  const file = view.files.find((item) => item.sha256 === sha256);
  if (!file) return <p>This case has no such file.</p>;
  const findings = view.findings.filter((item) => item.file === sha256);
  const address = `#/case/${view.case.id}/file/${sha256}`;
  const [start = 0, length = 0] = place.map((text) => (/^\d{1,15}$/.test(text) ? Number(text) : 0));
  const download = () =>
    run(async () => {
      save(`${sha256.slice(0, 16)}.zip`, await bytes(`/files/${sha256}/export`, "POST"));
    });
  return (
    <div className="file">
      <div>
        <section>
          <h2>{printable(nameOf(view.files, sha256), 200)}</h2>
          <dl className="facts">
            <dt>Type</dt>
            <dd>{file.type ?? "not identified"}</dd>
            <dt>Size</dt>
            <dd>{size(file.size)}</dd>
            <dt>SHA-256</dt>
            <dd>
              <code>{sha256}</code>
            </dd>
            <Family view={view} file={file} />
          </dl>
          {view.access === "reader" ? null : (
            <button type="button" disabled={busy} onClick={download}>
              Save as a ZIP with the password “infected”
            </button>
          )}
          <Trouble>{error}</Trouble>
        </section>
        <section>
          <h2>Findings in this file</h2>
          {findings.length ? <FindingList view={view} findings={findings} /> : <p>None.</p>}
        </section>
        <Noted view={view} sha256={sha256} />
      </div>
      <div>
        <section>
          <h2>Contents</h2>
          <Viewer
            sha256={sha256}
            size={file.size}
            mark={{ start: Math.min(start, file.size), length }}
            onMove={(to) => {
              location.hash = `${address}/${to.start}/${to.length}`;
            }}
          />
        </section>
        <Code view={view} sha256={sha256} onChange={props.onChange} />
      </div>
    </div>
  );
}

/** Links to what the file came from and to what came out of it. */
function Family({ view, file }: { view: CaseView; file: SampleFile }) {
  const link = (sha256: string, name: string) => (
    <a key={`${sha256} ${name}`} href={`#/case/${view.case.id}/file/${sha256}`}>
      {printable(name, 80) || "no name"}
    </a>
  );
  const parents = [...new Set(file.found.flatMap((place) => place.parent ?? []))];
  const children = view.files.flatMap((item) =>
    item.found
      .filter((place) => place.parent === file.sha256)
      .map((place) => link(item.sha256, place.name)),
  );
  return (
    <>
      {parents.length ? (
        <>
          <dt>Came from</dt>
          <dd className="links">
            {parents.map((parent) => link(parent, nameOf(view.files, parent)))}
          </dd>
        </>
      ) : null}
      {children.length ? (
        <>
          <dt>Contained</dt>
          <dd className="links">{children.slice(0, 100)}</dd>
        </>
      ) : null}
    </>
  );
}

/** Everything the plugins wrote down about the file, asked for only when it is opened. */
function Noted({ view, sha256 }: { view: CaseView; sha256: string }) {
  const [open, setOpen] = useState(false);
  return (
    <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>What the plugins noted</summary>
      {open ? <Facts path={`/cases/${view.case.id}/runs/${sha256}`} /> : null}
    </details>
  );
}

function Facts({ path }: { path: string }) {
  const { data, error } = useAsk<{ plugin: string; facts: Record<string, unknown> }[]>(path);
  return (
    <>
      {data ? <Trouble>{error}</Trouble> : <Loading error={error} />}
      {data
        ?.filter((run) => Object.keys(run.facts).length)
        .map((run) => {
          const text = JSON.stringify(run.facts, null, 2);
          return (
            <section key={run.plugin}>
              <h3>{run.plugin}</h3>
              <pre className="content">{readable(text.slice(0, MAX_FACTS))}</pre>
              {text.length > MAX_FACTS ? (
                <p>There is more. Save the JSON report to see it.</p>
              ) : null}
            </section>
          );
        })}
    </>
  );
}
