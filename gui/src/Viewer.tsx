import { type FormEvent, type ReactNode, useEffect, useRef, useState } from "react";
import { ask, bytes } from "./api.ts";
import {
  type Encoding,
  encodingOf,
  hexRows,
  looksLikeText,
  PAGE,
  pageStart,
  placeOf,
  type Span,
  TEXT_PAGE,
  textParts,
} from "./bytes.ts";
import { messageOf, useAction } from "./hooks.ts";
import { Trouble } from "./parts.tsx";

interface Props {
  sha256: string;
  size: number;
  mark: Span;
  onMove: (place: Span) => void;
}

/** What a file contains, as text or as bytes. Nothing in it is ever interpreted. */
export function Viewer(props: Props) {
  const { sha256, size } = props;
  const [head, setHead] = useState<Uint8Array>();
  const [chosen, setChosen] = useState<"text" | "hex">();
  const [error, setError] = useState("");

  useEffect(() => {
    let current = true;
    bytes(`/files/${sha256}/bytes?length=${PAGE}`).then(
      (data) => current && setHead(data),
      (problem) => current && setError(messageOf(problem)),
    );
    return () => {
      current = false;
    };
  }, [sha256]);

  if (error) return <Trouble>{error}</Trouble>;
  if (!head) return null;
  if (!size) return <p>The file is empty.</p>;
  const mode = chosen ?? (looksLikeText(head) ? "text" : "hex");
  return (
    <div className="viewer">
      <div className="controls">
        <fieldset className="filter">
          <legend className="unseen">Show as</legend>
          {(["text", "hex"] as const).map((name) => (
            <label key={name}>
              <input
                type="radio"
                name="mode"
                checked={mode === name}
                onChange={() => setChosen(name)}
              />
              {name === "text" ? "Text" : "Bytes"}
            </label>
          ))}
        </fieldset>
        <Finder {...props} />
      </div>
      <Page key={mode} {...props} mode={mode} encoding={encodingOf(head)} />
    </div>
  );
}

/** Goes to a place, or to where a text comes next. */
function Finder({ sha256, size, mark, onMove }: Props) {
  const [text, setText] = useState("");
  const [note, setNote] = useState("");
  const [run, { busy, error }] = useAction();
  const find = (event: FormEvent) => {
    event.preventDefault();
    if (!text) return;
    const place = text.startsWith("@") ? placeOf(text.slice(1)) : undefined;
    if (place !== undefined) {
      setNote(place < size ? "" : "The file ends before that.");
      if (place < size) onMove({ start: place, length: 1 });
      return;
    }
    run(async () => {
      const search = async (start: number) =>
        ask<{ start: number | null; length: number }>(
          "GET",
          `/files/${sha256}/find?start=${start}&text=${encodeURIComponent(text)}`,
        );
      let found = await search(mark.length ? mark.start + 1 : mark.start);
      let again = "";
      if (found.start === null) {
        found = await search(0);
        again = "Started again from the top.";
      }
      if (found.start === null) setNote("Not in this file.");
      else {
        setNote(again);
        onMove({ start: found.start, length: found.length });
      }
    });
  };
  return (
    <form className="finder" onSubmit={find}>
      <input
        type="text"
        aria-label="Find in this file"
        aria-describedby="finder-help"
        placeholder="Text, hex:4d 5a or @0x400"
        spellCheck={false}
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      <button type="submit" disabled={busy}>
        Find next
      </button>
      <span id="finder-help" className="unseen">
        Write hex: before bytes, and @ before a position.
      </span>
      <span role="status">{error || note}</span>
    </form>
  );
}

function Page(props: Props & { mode: "text" | "hex"; encoding: Encoding }) {
  const { sha256, size, mark, mode, encoding, onMove } = props;
  const length = mode === "text" ? TEXT_PAGE : PAGE;
  const start = mark.length ? pageStart(mark.start, length, size) : mark.start;
  const [shown, setShown] = useState<{ start: number; mark: Span; data: Uint8Array }>();
  const [error, setError] = useState("");
  const box = useRef<HTMLElement>(null);
  const { start: markStart, length: markLength } = mark;

  useEffect(() => {
    let current = true;
    bytes(`/files/${sha256}/bytes?start=${start}&length=${length}`).then(
      (data) => {
        if (!current) return;
        setError("");
        setShown({ start, mark: { start: markStart, length: markLength }, data });
      },
      (problem) => current && setError(messageOf(problem)),
    );
    return () => {
      current = false;
    };
  }, [sha256, start, length, markStart, markLength]);

  useEffect(() => {
    if (!shown || !box.current) return;
    const marked = box.current.querySelector("mark");
    if (marked) {
      box.current.scrollIntoView({ block: "nearest" });
      const place = marked.getBoundingClientRect().top - box.current.getBoundingClientRect().top;
      box.current.scrollTop += place - box.current.clientHeight / 3;
    } else box.current.scrollTop = 0;
  }, [shown]);

  if (error) return <Trouble>{error}</Trouble>;
  if (!shown) return null;
  const end = shown.start + shown.data.length;
  const move = (place: number) => onMove({ start: Math.max(place, 0), length: 0 });
  return (
    <>
      {/* biome-ignore lint/a11y/noNoninteractiveTabindex: the keyboard must be able to scroll it. */}
      <section ref={box} className="content" aria-label="Contents of the file" tabIndex={0}>
        {mode === "text" ? <Text {...shown} encoding={encoding} /> : <Hex {...shown} />}
      </section>
      <div className="pager">
        <button type="button" disabled={!shown.start} onClick={() => move(shown.start - length)}>
          Earlier
        </button>
        <button type="button" disabled={end >= size} onClick={() => move(end)}>
          Later
        </button>
        <span className="soft">
          Bytes 0x{shown.start.toString(16)} to 0x{end.toString(16)} of 0x{size.toString(16)}
          {mode === "text" && encoding !== "utf-8" ? `, read as ${encoding}` : ""}
        </span>
      </div>
    </>
  );
}

export function Text(props: { start: number; mark: Span; data: Uint8Array; encoding: Encoding }) {
  const [before, marked, after] = textParts(props.data, props.start, props.mark, props.encoding);
  return (
    <pre>
      {before}
      {marked ? <mark>{marked}</mark> : null}
      {after}
    </pre>
  );
}

export function Hex({ start, mark, data }: { start: number; mark: Span; data: Uint8Array }) {
  return (
    <pre className="hex">
      {hexRows(data, start, mark).map((row) => (
        <div key={row.offset}>
          <span className="soft">{row.offset}</span>
          {"  "}
          <span className="cells">{marks(row.cells, (cell) => `${cell.byte} `)}</span>
          {"   ".repeat(16 - row.cells.length)}{" "}
          <span>{marks(row.cells, (cell) => cell.letter)}</span>
        </div>
      ))}
    </pre>
  );
}

/** Cells in a row as runs of marked and other text. */
function marks<T extends { marked: boolean }>(cells: T[], text: (cell: T) => string): ReactNode[] {
  const runs: { marked: boolean; text: string }[] = [];
  for (const cell of cells) {
    const last = runs.at(-1);
    if (last?.marked === cell.marked) last.text += text(cell);
    else runs.push({ marked: cell.marked, text: text(cell) });
  }
  return runs.map((run, index) =>
    // biome-ignore lint/suspicious/noArrayIndexKey: the runs of a row have a fixed order.
    run.marked ? <mark key={index}>{run.text}</mark> : <span key={index}>{run.text}</span>,
  );
}
