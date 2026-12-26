import { useEffect, useState } from "react";
import { ask } from "./api.ts";
import { useAction, useAsk } from "./hooks.ts";
import { Trouble } from "./parts.tsx";
import { claim, many, printable } from "./text.ts";
import type { CaseView, CodeFunction, CodeView } from "./types.ts";

const MAX_ROWS = 300;

/** The functions of a program, or the button that has it taken apart. */
export function Code(props: { view: CaseView; sha256: string; onChange: () => void }) {
  const { view, sha256, onChange } = props;
  const { data, error, again } = useAsk<CodeView>(`/cases/${view.case.id}/code/${sha256}`);
  const [run, action] = useAction();
  // biome-ignore lint/correctness/useExhaustiveDependencies: a new view means that a check ended.
  useEffect(again, [view, again]);

  if (!data?.possible) return <Trouble>{error}</Trouble>;
  const start = () =>
    run(async () => {
      await ask("POST", `/cases/${view.case.id}/decompile/${sha256}`);
      onChange();
    });
  return (
    <section>
      <h2>Code</h2>
      {data.functions ? (
        <>
          <Trouble>{data.message}</Trouble>
          {data.file ? <Functions view={view} code={data.file} functions={data.functions} /> : null}
        </>
      ) : (
        <>
          <p>
            Ghidra can turn this program back into readable code. That can take up to 15 minutes,
            and it does not run the program.
          </p>
          {view.access === "reader" ? (
            <p>An editor of this case can start that.</p>
          ) : (
            <button type="button" disabled={action.busy} onClick={start}>
              Take it apart
            </button>
          )}
        </>
      )}
      <Trouble>{action.error || error}</Trouble>
    </section>
  );
}

function Functions(props: { view: CaseView; code: string; functions: CodeFunction[] }) {
  const { view, code, functions } = props;
  const [text, setText] = useState("");
  const wanted = text.trim().toLowerCase();
  const claims = new Map(view.findings.map((finding) => [finding.id, claim(finding)]));
  const found = functions
    .map((item) => ({
      ...item,
      place: `0x${item.address.toString(16)}`,
      says: item.findings.map((id) => claims.get(id)).filter((said) => said !== undefined),
    }))
    .filter((item) =>
      [item.name, item.place, ...item.says].some((part) => part.toLowerCase().includes(wanted)),
    )
    .sort((a, b) => b.says.length - a.says.length || a.address - b.address);
  return (
    <>
      <p>
        <a href={`#/case/${view.case.id}/file/${code}`}>Read all of it</a>, or go to one of{" "}
        {many(functions.length, "function")}. Those with findings come first. This is Ghidra’s best
        guess, not the original source.
      </p>
      <input
        type="text"
        className="wanted"
        aria-label="Find a function"
        placeholder="Name, 0x address or finding"
        spellCheck={false}
        value={text}
        onChange={(event) => setText(event.target.value)}
      />
      {found.length ? (
        <ul className="reasons functions">
          {found.slice(0, MAX_ROWS).map((item) => (
            <li key={item.address}>
              <a href={`#/case/${view.case.id}/file/${code}/${item.start}/${item.length}`}>
                <code>{printable(item.name, 80) || item.place}</code>
              </a>
              <span className="soft">
                {item.place}, {many(item.size, "byte")}
                {item.says.length ? `: ${item.says.join(", ")}` : ""}
              </span>
            </li>
          ))}
        </ul>
      ) : (
        <p>No function fits.</p>
      )}
      {found.length > MAX_ROWS ? (
        <p className="soft">
          {found.length - MAX_ROWS} more. Write a part of the name to see them.
        </p>
      ) : null}
    </>
  );
}
