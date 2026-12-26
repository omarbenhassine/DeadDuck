import { useState } from "react";
import { useAsk } from "./hooks.ts";
import { Trouble, Verdict } from "./parts.tsx";
import { caseName, claim, defanged, kindName, many, printable, SEVERITIES } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Finding, Relation, Severity } from "./types.ts";

const MAX_ROWS = 1000;

/** Leads to the place in the file, the event or the function that a finding is about. */
export function evidenceLink(view: CaseView, finding: Finding): string {
  const event = finding.evidence.find((piece) => piece.kind === "event");
  if (event) {
    const { file, plugin } = finding;
    return `#/case/${view.case.id}/behaviour/${file}/${encodeURIComponent(plugin)}/${event.start}`;
  }
  const place = finding.evidence.find((piece) => piece.kind === "offset");
  if (finding.code && !place) {
    const { file, start, length } = finding.code;
    return `#/case/${view.case.id}/file/${file}/${start}/${length}`;
  }
  const end = place ? `/${place.start}/${place.length ?? 1}` : "";
  return `#/case/${view.case.id}/file/${finding.file}${end}`;
}

/** Evidence that is not a position in the file, such as a function of a program. */
function otherPlaces(finding: Finding): string {
  return finding.evidence
    .filter((piece) => piece.kind !== "offset")
    .slice(0, 3)
    .map(
      ({ kind, start }) => `, ${kind} ${kind === "function" ? `0x${start.toString(16)}` : start}`,
    )
    .join("");
}

function FindingLine({ view, finding }: { view: CaseView; finding: Finding }) {
  return (
    <>
      <a href={evidenceLink(view, finding)}>{claim(finding)}</a>
      <span className="soft">
        F-{finding.id}, <span className={finding.severity}>{finding.severity}</span> severity,{" "}
        {finding.confidence} confidence, in {printable(nameOf(view.files, finding.file), 60)}
        {otherPlaces(finding)}
        {finding.attack.length
          ? `, ${finding.attack.map((id) => printable(id, 20)).join(", ")}`
          : ""}
      </span>
    </>
  );
}

export function Reasons({ view }: { view: CaseView }) {
  const known = new Map(view.findings.map((finding) => [finding.id, finding]));
  const pick = (numbers: number[]) =>
    numbers.map((id) => known.get(id)).filter((finding) => finding !== undefined);
  const { reasons_for, reasons_against, not_checked } = view.verdict;
  return (
    <>
      <section>
        <h2>Why</h2>
        {reasons_for.length ? (
          <ul className="reasons">
            {pick(reasons_for).map((finding) => (
              <li key={finding.id}>
                <FindingLine view={view} finding={finding} />
              </li>
            ))}
          </ul>
        ) : (
          <p>No finding was strong enough to count as a reason.</p>
        )}
      </section>
      {reasons_against.length ? (
        <section>
          <h2>What speaks against it</h2>
          <p className="soft">
            This never lowers the verdict, because malware can carry stolen signatures.
          </p>
          <ul className="reasons">
            {pick(reasons_against).map((finding) => (
              <li key={finding.id}>
                <FindingLine view={view} finding={finding} />
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <section>
        <h2>What was not checked</h2>
        {not_checked.length ? (
          <ul className="gaps">
            {not_checked.map((line) => (
              <li key={line}>{printable(line, 400)}</li>
            ))}
          </ul>
        ) : (
          <p>Every check that applies to these files ran to the end.</p>
        )}
      </section>
    </>
  );
}

export function FindingList({ view, findings }: { view: CaseView; findings: Finding[] }) {
  const ordered = [...findings].sort(
    (a, b) => SEVERITIES.indexOf(a.severity) - SEVERITIES.indexOf(b.severity) || a.id - b.id,
  );
  return (
    <>
      <ul className="reasons">
        {ordered.slice(0, MAX_ROWS).map((finding) => (
          <li key={finding.id}>
            <FindingLine view={view} finding={finding} />
          </li>
        ))}
      </ul>
      <LeftOut count={ordered.length - MAX_ROWS} />
    </>
  );
}

export function LeftOut({ count }: { count: number }) {
  return count > 0 ? (
    <p className="soft">{many(count, "more is", "more are")} left out here. The report has all.</p>
  ) : null;
}

export function Findings({ view }: { view: CaseView }) {
  const [level, setLevel] = useState<Severity | "all">("all");
  const count = (name: Severity) => view.findings.filter((item) => item.severity === name).length;
  const shown = view.findings.filter((item) => level === "all" || item.severity === level);
  return (
    <section>
      <h2>Findings</h2>
      <fieldset className="filter">
        <legend className="unseen">Severity to show</legend>
        {(["all", ...SEVERITIES] as const).map((name) => (
          <label key={name}>
            <input
              type="radio"
              name="severity"
              checked={level === name}
              onChange={() => setLevel(name)}
            />
            {name === "all" ? `All ${view.findings.length}` : `${name} ${count(name)}`}
          </label>
        ))}
      </fieldset>
      {shown.length ? <FindingList view={view} findings={shown} /> : <p>None.</p>}
    </section>
  );
}

export function Addresses({ view }: { view: CaseView }) {
  const [copied, setCopied] = useState("");
  const shown = view.indicators.map((item) => ({ ...item, safe: defanged(item.kind, item.value) }));
  const copy = async () => {
    const hashes = view.files.map((file) => `sha256\t${file.sha256}`);
    const lines = shown.map((item) => `${item.kind}\t${printable(item.safe, 2000)}`);
    try {
      await navigator.clipboard.writeText([...lines, ...hashes].join("\n"));
      setCopied("Copied, with the hashes of all files.");
    } catch {
      setCopied("The browser did not allow copying.");
    }
  };
  return (
    <section>
      <h2>Addresses, paths and other traces</h2>
      <p className="soft">
        Ordinary software contains such traces too. Check one before you block it. Addresses are
        written so that they cannot be opened by accident.
      </p>
      <p>
        <button type="button" onClick={copy}>
          Copy all
        </button>{" "}
        <span role="status">{copied}</span>
      </p>
      <div className="wide">
        <table>
          <thead>
            <tr>
              <th>Kind</th>
              <th>Value</th>
              <th>Where</th>
            </tr>
          </thead>
          <tbody>
            {shown.slice(0, MAX_ROWS).map((item) => (
              <tr key={`${item.kind} ${item.value}`}>
                <td className="short">{kindName(item.kind)}</td>
                <td>
                  <code>{printable(item.safe, 500)}</code>
                </td>
                <td>
                  {item.seen[0] ? (
                    <a href={`#/case/${view.case.id}/file/${item.seen[0].file}`}>
                      {printable(nameOf(view.files, item.seen[0].file), 60)}
                    </a>
                  ) : null}{" "}
                  <span className="soft">{printable(item.seen[0]?.context ?? "", 150)}</span>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <LeftOut count={shown.length - MAX_ROWS} />
    </section>
  );
}

const SHARED: Record<string, string> = {
  "same-file": "The same file",
  "similar-file": "Nearly the same file",
  capability: "A program that can do the same things",
  "import-hash": "Same import hash",
  "debug-path": "Built in the same folder",
  "module-id": "Same .NET build",
  signer: "Signed by the same name",
  mutex: "Made the same mutex when it ran",
  service: "Installed the same service when it ran",
};

export function Related({ view }: { view: CaseView }) {
  const { data, error } = useAsk<Relation[]>(`/cases/${view.case.id}/related`);
  return (
    <section>
      <h2>Related cases</h2>
      <p className="soft">Hints from your earlier cases. They never change the verdict.</p>
      <Trouble>{error}</Trouble>
      {data?.length === 0 ? <p>No other case has anything in common with this one.</p> : null}
      {data?.map((relation) => (
        <article key={relation.case} className="relation">
          <h3>
            <a href={`#/case/${relation.case}`}>
              Case {caseName(relation.case)}, {printable(relation.title, 80)}
            </a>
          </h3>
          <p>
            <Verdict result={relation.verdict} />, {relation.strength} link
          </p>
          <ul>
            {relation.links.slice(0, 12).map((link) => (
              <li key={`${link.kind} ${link.value} ${link.file}`}>
                {SHARED[link.kind] ?? kindName(link.kind)}
                {link.kind === "same-file" || link.kind === "similar-file" ? (
                  <>
                    :{" "}
                    <a href={`#/case/${view.case.id}/file/${link.file}`}>
                      {printable(nameOf(view.files, link.file), 80)}
                    </a>
                    {link.kind === "similar-file" ? ` (TLSH distance ${link.value})` : ""}
                  </>
                ) : (
                  <>
                    : <code>{printable(defanged(link.kind, link.value), 300)}</code>
                  </>
                )}
              </li>
            ))}
          </ul>
          <LeftOut count={relation.links.length - 12} />
        </article>
      ))}
    </section>
  );
}

export function Checks({ view }: { view: CaseView }) {
  return (
    <section>
      <h2>Checks that ran</h2>
      <div className="wide">
        <table>
          <thead>
            <tr>
              <th>Plugin</th>
              <th>File</th>
              <th>Outcome</th>
              <th>Time</th>
              <th>Note</th>
            </tr>
          </thead>
          <tbody>
            {view.runs.slice(0, MAX_ROWS).map((run) => (
              <tr key={`${run.plugin} ${run.file}`}>
                <td className="short">
                  {run.plugin} <span className="soft">{run.version}</span>
                </td>
                <td>{printable(nameOf(view.files, run.file), 60)}</td>
                <td className="short">{run.outcome}</td>
                <td className="short">{run.seconds.toFixed(1)} s</td>
                <td>{printable(run.message, 300)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <LeftOut count={view.runs.length - MAX_ROWS} />
    </section>
  );
}
