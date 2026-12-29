import { useEffect, useRef, useState } from "react";
import { ask, bytes, save } from "./api.ts";
import { useAction, useAsk } from "./hooks.ts";
import { isUnsaved, keepDraft, savedDraft, tidyDraft, useDraft } from "./notes.ts";
import { Trouble } from "./parts.tsx";
import { caseName, claim, printable, SEVERITIES } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Notes } from "./types.ts";

export function Report({ view }: { view: CaseView }) {
  const { id } = view.case;
  const { data, error } = useAsk<Notes>(`/cases/${id}/notes`);
  useEffect(() => {
    tidyDraft(id);
    return () => tidyDraft(id);
  }, [id]);
  if (!data) return error ? <Trouble>{error}</Trouble> : null;
  return <Editor view={view} saved={data} />;
}

function Editor({ view, saved }: { view: CaseView; saved: Notes }) {
  const { id } = view.case;
  const path = `/cases/${id}`;
  const reads = view.access === "reader"; // and gets the report that the editors made
  const draft = useDraft(id);
  const mine = draft && !reads ? draft : { ...saved, was: saved };
  const out = new Set(mine.left_out);
  const [preview, setPreview] = useState("");
  const [run, { busy, error }] = useAction();
  const frame = useRef<HTMLIFrameElement>(null);

  useEffect(() => () => URL.revokeObjectURL(preview), [preview]);

  const keep = async () => {
    if (reads) return;
    keepDraft(id, mine); // so that there is something to mark as saved
    savedDraft(id, await ask<Notes>("PUT", `${path}/notes`, mine));
  };
  const make = (kind: "html" | "json" | "stix") =>
    run(async () => {
      await keep();
      const end = kind === "stix" ? "-stix.json" : `.${kind}`;
      save(`deadduck-case-${caseName(id)}${end}`, await bytes(`${path}/report.${kind}`));
    });
  const show = () =>
    run(async () => {
      await keep();
      const page = new Blob([await bytes(`${path}/report.html`)], { type: "text/html" });
      setPreview(URL.createObjectURL(page));
    });
  const unsaved = isUnsaved(mine);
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
            value={mine.text}
            onChange={(event) => keepDraft(id, { ...mine, text: event.target.value })}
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
                  if (event.target.checked) out.delete(finding.id);
                  else out.add(finding.id);
                  keepDraft(id, { ...mine, left_out: [...out] });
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
