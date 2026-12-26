import { useEffect, useRef, useState } from "react";
import { bytes } from "./api.ts";
import { type Excerpt, excerpt, excerptStart, LOOK } from "./bytes.ts";
import { messageOf, useWide } from "./hooks.ts";
import { Glyph, Trouble } from "./parts.tsx";
import { About, evidenceLink } from "./sections.tsx";
import { claim, many, printable } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Finding } from "./types.ts";
import { Hex, Text } from "./Viewer.tsx";

/** Why the verdict is what it is, with the evidence of one reason next to it. */
export function Reasons({ view }: { view: CaseView }) {
  const wide = useWide();
  const known = new Map(view.findings.map((finding) => [finding.id, finding]));
  const pick = (numbers: number[]) =>
    numbers.map((id) => known.get(id)).filter((finding) => finding !== undefined);
  const reasons = pick(view.verdict.reasons_for);
  const against = pick(view.verdict.reasons_against);
  const { not_checked } = view.verdict;
  const [wanted, setWanted] = useState<number>();
  const all = [...reasons, ...against];
  const chosen = all.find((finding) => finding.id === wanted) ?? all[0];
  const evidence = chosen ? <Evidence key={chosen.id} view={view} finding={chosen} /> : null;
  const list = (findings: Finding[]) => (
    <ul className="choices">
      {findings.map((finding) => (
        <li key={finding.id}>
          <button
            type="button"
            aria-pressed={finding === chosen}
            onClick={() => setWanted(finding.id)}
          >
            <strong>{claim(finding)}</strong>
            <About view={view} finding={finding} />
          </button>
          {finding === chosen && !wide ? evidence : null}
        </li>
      ))}
    </ul>
  );
  return (
    <div className="why">
      <div>
        <section>
          <h2>Why</h2>
          {reasons.length ? (
            list(reasons)
          ) : (
            <p>
              {view.work.phase === "idle"
                ? "No finding was strong enough to count as a reason."
                : "No reason so far. The checks are still running."}
            </p>
          )}
        </section>
        {against.length ? (
          <section>
            <h2>What speaks against it</h2>
            <p className="soft">
              This never lowers the verdict, because malware can carry stolen signatures.
            </p>
            {list(against)}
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
            <p className="gaps-short">
              <Glyph name="check" />
              Every check that applies to these files ran to the end.
            </p>
          )}
        </section>
      </div>
      {wide ? evidence : null}
    </div>
  );
}

/** The bytes that a finding is about, with a way to all of the file. */
function Evidence({ view, finding }: { view: CaseView; finding: Finding }) {
  const places = finding.evidence.filter((piece) => piece.kind === "offset");
  const [at, setAt] = useState(0);
  const place = places[at];
  const event = finding.evidence.some((piece) => piece.kind === "event");
  const length = place?.length ?? 1;
  const title = `Evidence for F-${finding.id}`;
  return (
    <aside className="evidence" aria-label={title}>
      <header>
        <h2>{title}</h2>
        <p className="soft">
          {place && !event ? `0x${hex(place.start)} to 0x${hex(place.start + length)} of ` : "In "}
          {printable(nameOf(view.files, finding.file), 80)}
        </p>
      </header>
      {event ? (
        <p>This was recorded while the sample ran in a sandbox.</p>
      ) : place ? (
        <Bytes sha256={finding.file} start={place.start} length={length} />
      ) : finding.code ? (
        <p>This is about a part of the program's code.</p>
      ) : (
        <p>This is about the file as a whole, not about one place in it.</p>
      )}
      <footer>
        <a className="button" href={evidenceLink(view, finding, place)}>
          {event
            ? "Open what it did"
            : place
              ? "Open the file here"
              : finding.code
                ? "Open the code"
                : "Open the file"}
        </a>
        {places.length > 1 && !event ? (
          <button type="button" onClick={() => setAt((at + 1) % places.length)}>
            Next place
            <span className="soft">
              {at + 1} of {many(places.length, "place")}
            </span>
          </button>
        ) : null}
        <span className="soft">Text from samples is shown, never run.</span>
      </footer>
    </aside>
  );
}

const hex = (place: number) => place.toString(16);

function Bytes({ sha256, start, length }: { sha256: string; start: number; length: number }) {
  const [shown, setShown] = useState<Excerpt>();
  const [error, setError] = useState("");
  const box = useRef<HTMLElement>(null);
  const from = excerptStart(start);

  useEffect(() => {
    let current = true;
    bytes(`/files/${sha256}/bytes?start=${from}&length=${LOOK}`).then(
      (data) => {
        if (!current) return;
        setError("");
        setShown(excerpt(data, from, { start, length }));
      },
      (problem) => current && setError(messageOf(problem)),
    );
    return () => {
      current = false;
    };
  }, [sha256, from, start, length]);

  // Only the box moves, so that choosing a reason does not make the page jump.
  useEffect(() => {
    const marked = shown && box.current?.querySelector("mark");
    if (!marked || !box.current) return;
    const place = marked.getBoundingClientRect().top - box.current.getBoundingClientRect().top;
    box.current.scrollTop += place - box.current.clientHeight / 3;
  }, [shown]);

  if (error) return <Trouble>{error}</Trouble>;
  return (
    // biome-ignore lint/a11y/noNoninteractiveTabindex: the keyboard must be able to scroll it.
    <section ref={box} className="content" aria-label="Bytes of the evidence" tabIndex={0}>
      {shown?.encoding ? <Text {...shown} encoding={shown.encoding} /> : null}
      {shown && !shown.encoding ? <Hex {...shown} /> : null}
    </section>
  );
}
