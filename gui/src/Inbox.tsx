import { type DragEvent, useRef, useState } from "react";
import { ask, upload } from "./api.ts";
import { FILTERS, fits, ORDERS, type Order, sorted } from "./cases.ts";
import { messageOf, useAction, useAsk, useChoice, useMe, useTitle } from "./hooks.ts";
import { Loading, ProgressBar, Sign, State, signOf, Trouble, working } from "./parts.tsx";
import { caseName, headline, many, moment, printable } from "./text.ts";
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
      {me.role === "analyst" ? <Drop status={status} onChange={again} /> : null}
      {cases ? <Trouble>{error}</Trouble> : <Loading error={error} />}
      {cases?.length === 0 ? <Nothing /> : null}
      {cases?.length ? <List cases={cases} /> : null}
    </>
  );
}

function Nothing() {
  const analyst = useMe().role === "analyst";
  const [run, { busy, error }] = useAction();
  const practise = () =>
    run(async () => {
      location.hash = `#/case/${(await ask<CaseRow>("POST", "/practice")).id}`;
    });
  return (
    <section className="nothing">
      <img src="/duck-full.webp" alt="" width="440" height="226" />
      <h1>No cases yet</h1>
      <p>
        {analyst
          ? "Drop a file above to open your first one. DeadDuck takes it apart, says what it found, and shows the bytes behind each finding."
          : "Cases will be listed here when somebody shares them with you."}
      </p>
      {analyst ? (
        <>
          <p>Or try it first with a harmless example. It takes about five minutes.</p>
          <button type="button" disabled={busy} onClick={practise}>
            Open the practice case
          </button>
          <Trouble>{error}</Trouble>
        </>
      ) : null}
    </section>
  );
}

// A number of findings that stands for each filter.
const COUNTS = { "to-check": 1, nothing: 0, unfinished: null } as const;

function List({ cases }: { cases: CaseRow[] }) {
  const [filter, setFilter] = useChoice("cases-shown", FILTERS, "all");
  const [order, setOrder] = useChoice("cases-order", Object.keys(ORDERS) as Order[], "newest");
  const [open, setOpen] = useState(false); // only matters on a small screen
  const shown = sorted(
    cases.filter((row) => fits(row, filter)),
    order,
  );
  return (
    <section className="case-list" aria-label="Cases">
      <div className="heading">
        <h1>Cases</h1>
        <button
          type="button"
          className="small-only"
          aria-expanded={open}
          onClick={() => setOpen(!open)}
        >
          Filter and sort
        </button>
        <label className={open ? "choice" : "choice closed"}>
          Sort by
          <select value={order} onChange={(event) => setOrder(event.target.value as Order)}>
            {Object.entries(ORDERS).map(([key, name]) => (
              <option key={key} value={key}>
                {name}
              </option>
            ))}
          </select>
        </label>
      </div>
      {/* biome-ignore lint/a11y/useSemanticElements: a fieldset is for a form. */}
      <div
        className={open ? "filters choice" : "filters choice closed"}
        role="group"
        aria-label="Cases to show"
      >
        {FILTERS.map((one) => (
          <button
            key={one}
            type="button"
            aria-pressed={one === filter}
            onClick={() => setFilter(one)}
          >
            {one === "all" ? null : <Sign name={signOf(COUNTS[one])} height={16} />}
            {one === "all" ? "All" : one === "to-check" ? "To check" : headline(COUNTS[one])}
            <span className="soft">{cases.filter((row) => fits(row, one)).length}</span>
          </button>
        ))}
      </div>
      {shown.length ? (
        <ul className="cases">
          {shown.map((row) => (
            <Row key={row.id} row={row} />
          ))}
        </ul>
      ) : (
        <p className="empty">
          No case fits this filter now.{" "}
          <button type="button" onClick={() => setFilter("all")}>
            Show all cases
          </button>
        </p>
      )}
    </section>
  );
}

function Row({ row }: { row: CaseRow }) {
  return (
    <li>
      <a href={`#/case/${row.id}`}>
        <span className="number">{caseName(row.id)}</span>
        <span className="name">{printable(row.title, 120)}</span>
        <span className="result">
          <State toCheck={row.to_check} />
        </span>
        <Covered row={row} />
        <span className="soft">{many(row.files, "file")}</span>
        <time dateTime={row.created}>{moment(row.created)}</time>
      </a>
    </li>
  );
}

/** How far the checks came. */
function Covered({ row }: { row: CaseRow }) {
  const doing = working(row);
  if (doing) {
    return (
      <span className={row.work.error ? "covered failed" : "covered"}>
        {printable(doing, 300)}
        <ProgressBar {...row} />
      </span>
    );
  }
  if (!row.not_checked) return <span className="covered soft">Every check ran</span>;
  return (
    <span className="covered gaps">
      <Sign name="warning" height={16} />
      {many(row.not_checked, "gap")} in the checks
    </span>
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
        <svg className="sign" aria-hidden="true" viewBox="0 0 20 20" width="26" height="26">
          <path d="M10 14V3M5.500 7.500 10 3l4.500 4.500M3 13v4h14v-4" />
        </svg>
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
