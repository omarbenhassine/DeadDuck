import { bytes, save } from "./api.ts";
import { useAction } from "./hooks.ts";
import { Trouble } from "./parts.tsx";
import { FindingList } from "./sections.tsx";
import { printable, size } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView } from "./types.ts";

export function FilePanel({ view, sha256 }: { view: CaseView; sha256: string }) {
  const [run, { busy, error }] = useAction();
  const file = view.files.find((item) => item.sha256 === sha256);
  if (!file) return <p>This case has no such file.</p>;
  const findings = view.findings.filter((item) => item.file === sha256);
  const download = () =>
    run(async () => {
      save(`${sha256.slice(0, 16)}.zip`, await bytes(`/files/${sha256}/export`, "POST"));
    });
  return (
    <>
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
        </dl>
        <button type="button" disabled={busy} onClick={download}>
          Save as a ZIP with the password “infected”
        </button>
        <Trouble>{error}</Trouble>
      </section>
      <section>
        <h2>Findings in this file</h2>
        {findings.length ? <FindingList view={view} findings={findings} /> : <p>None.</p>}
      </section>
    </>
  );
}
