import { type DragEvent, useRef, useState } from "react";
import { upload } from "./api.ts";
import { messageOf, useAsk, useMe, useTitle } from "./hooks.ts";
import { ProgressBar, Trouble, Verdict, working } from "./parts.tsx";
import { caseName, many, moment, printable } from "./text.ts";
import type { CaseRow, Status } from "./types.ts";

export function Inbox({ status }: { status: Status | undefined }) {
  const me = useMe();
  useTitle("");
  const [active, setActive] = useState(true);
  const { data: cases, error, again } = useAsk<CaseRow[]>("/cases", active ? 1000 : 5000);
  const busy = cases?.some((row) => row.work.phase !== "idle") ?? true;
  if (busy !== active) setActive(busy);
  return (
    <>
      <h1 className="unseen">Cases</h1>
      {me.role === "analyst" ? <Drop status={status} onChange={again} /> : null}
      <Trouble>{error}</Trouble>
      {cases?.length === 0 ? (
        <p className="empty">
          {me.role === "analyst"
            ? "Your cases will be listed here. Drop a file above to start one."
            : "Cases will be listed here when somebody shares them with you."}
        </p>
      ) : null}
      <ul className="cases">
        {cases?.map((row) => (
          <Row key={row.id} row={row} />
        ))}
      </ul>
    </>
  );
}

function Row({ row }: { row: CaseRow }) {
  const doing = working(row);
  return (
    <li className={row.verdict ?? "none"}>
      <a href={`#/case/${row.id}`}>
        <span className="number">{caseName(row.id)}</span>
        <span className="name">{printable(row.title, 120)}</span>
        <Verdict result={row.verdict} />
        <span className="detail">
          {many(row.files, "file")}
          {row.not_checked ? `, ${many(row.not_checked, "gap")} in the checks` : ""}
        </span>
        <span className={row.work.error ? "doing failed" : "doing"}>
          {printable(doing, 300)}
          <ProgressBar {...row} />
        </span>
        <time dateTime={row.created}>{moment(row.created)}</time>
      </a>
    </li>
  );
}

function Drop({ status, onChange }: { status: Status | undefined; onChange: () => void }) {
  const input = useRef<HTMLInputElement>(null);
  const [over, setOver] = useState(false);
  const [together, setTogether] = useState(false);
  const [quick, setQuick] = useState(false);
  const [password, setPassword] = useState("");
  const [sending, setSending] = useState(0);
  const [errors, setErrors] = useState<string[]>([]);

  const take = async (files: File[]) => {
    if (!files.length) return;
    setErrors([]);
    const options = { quick, passwords: password ? [password] : [] };
    const groups = together ? [files] : files.map((file) => [file]);
    setSending((count) => count + groups.length);
    for (const group of groups) {
      try {
        const total = group.reduce((sum, file) => sum + file.size, 0);
        if (status && total > status.max_mb * 1024 * 1024) {
          throw new Error(`larger than the limit of ${status.max_mb} MB`);
        }
        await upload(group, options);
      } catch (error) {
        const name = printable(group[0]?.name ?? "", 100);
        setErrors((old) => [...old, `${name}: ${messageOf(error)}`]);
      }
      setSending((count) => count - 1);
      onChange();
    }
    setPassword("");
  };

  const drop = (event: DragEvent) => {
    event.preventDefault();
    setOver(false);
    const items = [...event.dataTransfer.items].filter((item) => item.kind === "file");
    if (items.some((item) => item.webkitGetAsEntry()?.isDirectory)) {
      setErrors(["Pack a folder into a ZIP first, then drop that."]);
      return;
    }
    take([...event.dataTransfer.files]);
  };

  return (
    <section aria-label="New case" className="drop-area">
      {/* biome-ignore lint/a11y/noStaticElementInteractions: the button inside does the same. */}
      <div
        className={over ? "drop over" : "drop"}
        onDragOver={(event) => {
          event.preventDefault();
          setOver(true);
        }}
        onDragLeave={() => setOver(false)}
        onDrop={drop}
      >
        <p>
          <strong>Drop suspicious files here</strong>
          <span>
            They stay on {useMe().name ? "the server" : "this computer"}, encrypted, and are never
            run.
          </span>
        </p>
        <button type="button" className="main" onClick={() => input.current?.click()}>
          Choose files
        </button>
        <input
          ref={input}
          type="file"
          multiple
          hidden
          onChange={(event) => {
            take([...(event.target.files ?? [])]);
            event.target.value = "";
          }}
        />
      </div>
      <div className="options">
        <label>
          <input
            type="checkbox"
            checked={together}
            onChange={(event) => setTogether(event.target.checked)}
          />
          Put files dropped together in one case
        </label>
        <label>
          <input
            type="checkbox"
            checked={quick}
            onChange={(event) => setQuick(event.target.checked)}
          />
          Leave out the slower checks
        </label>
        <label>
          Password, if a file is locked
          <input
            type="text"
            autoComplete="off"
            spellCheck={false}
            value={password}
            onChange={(event) => setPassword(event.target.value)}
          />
        </label>
      </div>
      <p className="sending" role="status">
        {sending ? `Taking in ${many(sending, "case")}` : ""}
      </p>
      {errors.map((error) => (
        <Trouble key={error}>{error}</Trouble>
      ))}
    </section>
  );
}
