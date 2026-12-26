import { useEffect, useRef, useState } from "react";
import { ask, bytes, save } from "./api.ts";
import { useAction, useAsk } from "./hooks.ts";
import { Trouble } from "./parts.tsx";
import { caseName, claim, printable, SEVERITIES } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Notes } from "./types.ts";

export function Report({ view }: { view: CaseView }) {
  const { data, error } = useAsk<Notes>(`/cases/${view.case.id}/notes`);
  if (!data) return error ? <Trouble>{error}</Trouble> : null;
  return <Editor view={view} saved={data} />;
}

function Editor({ view, saved }: { view: CaseView; saved: Notes }) {
  const path = `/cases/${view.case.id}`;
  const [text, setText] = useState(saved.text);
  const [out, setOut] = useState(() => new Set(saved.left_out));
  const [kept, setKept] = useState(saved);
  const [preview, setPreview] = useState("");
  const [run, { busy, error }] = useAction();
  const frame = useRef<HTMLIFrameElement>(null);

  useEffect(() => () => URL.revokeObjectURL(preview), [preview]);

  const reads = view.access === "reader"; // and gets the report that the editors made
  const keep = async () => {
    if (reads) return;
    const wanted = { text, left_out: [...out], was: kept };
    setKept(await ask<Notes>("PUT", `${path}/notes`, wanted));
  };
  const make = (kind: "html" | "json" | "stix") =>
    run(async () => {
      await keep();
      const end = kind === "stix" ? "-stix.json" : `.${kind}`;
      save(`deadduck-case-${caseName(view.case.id)}${end}`, await bytes(`${path}/report.${kind}`));
    });
  const show = () =>
    run(async () => {
      await keep();
      const page = new Blob([await bytes(`${path}/report.html`)], { type: "text/html" });
      setPreview(URL.createObjectURL(page));
    });
  const unsaved = text !== kept.text || [...out].sort().join() !== [...kept.left_out].sort().join();
  const ordered = [...view.findings].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.id - b.id,
  );
  return (
    <section className={preview ? "report beside" : "report"}>
      <div>
        <h2>Report</h2>
        <label className="notes">
          Notes, which come first in the report
          <textarea
            rows={6}
            readOnly={reads}
            maxLength={50_000}
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
        </label>
        <fieldset className="choose" disabled={reads}>
          <legend>Findings to include</legend>
          {ordered.length ? null : <p>There are none.</p>}
          {ordered.slice(0, 1000).map((finding) => (
            <label key={finding.id}>
              <input
                type="checkbox"
                checked={!out.has(finding.id)}
                onChange={(event) => {
                  const next = new Set(out);
                  if (event.target.checked) next.delete(finding.id);
                  else next.add(finding.id);
                  setOut(next);
                }}
              />
              <span>
                {claim(finding)}{" "}
                <span className="soft">
                  {finding.severity}, in {printable(nameOf(view.files, finding.file), 60)}
                </span>
              </span>
            </label>
          ))}
        </fieldset>
        <p className="soft">The report says how many findings were left out.</p>
        <div className="buttons">
          <button type="button" className="main" disabled={busy} onClick={show}>
            Preview
          </button>
          <button type="button" disabled={busy} onClick={() => make("html")}>
            Save HTML
          </button>
          <button type="button" disabled={busy} onClick={() => make("json")}>
            Save JSON
          </button>
          <button type="button" disabled={busy} onClick={() => make("stix")}>
            Save STIX
          </button>
          {reads ? null : (
            <button type="button" disabled={busy || !unsaved} onClick={() => run(keep)}>
              {unsaved ? "Save notes" : "Notes are saved"}
            </button>
          )}
        </div>
        <Trouble>{error}</Trouble>
      </div>
      {preview ? (
        <div>
          <p className="print">
            <button type="button" onClick={() => frame.current?.contentWindow?.print()}>
              Print, or save as PDF
            </button>
          </p>
          {/* The report has no scripts, and the sandbox would not run any. */}
          <iframe
            ref={frame}
            title="Preview of the report"
            sandbox="allow-same-origin allow-modals"
            src={preview}
          />
        </div>
      ) : null}
    </section>
  );
}
