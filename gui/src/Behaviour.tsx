import { useEffect, useMemo, useRef, useState } from "react";
import { inOrder, processes } from "./events.ts";
import { useAsk } from "./hooks.ts";
import { Loading, Trouble } from "./parts.tsx";
import { caseName, many, printable, targetOf } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Detonation, Recorded, SampleEvent } from "./types.ts";

const PAGE = 300;
const KINDS = ["process", "file", "registry", "network", "system"] as const;

/** What the samples did when they ran. `place` can name one event: file, plugin and number. */
export function Behaviour({ view, place }: { view: CaseView; place: string[] }) {
  const { data, error } = useAsk<Recorded[]>(`/cases/${view.case.id}/behaviour`, 0, view);
  const [file, plugin, number] = place;
  const named = data?.findIndex((item) => item.file === file && item.plugin === plugin) ?? -1;
  const [chosen, setChosen] = useState<number>();
  const index = chosen ?? Math.max(named, 0);
  const shown = data?.[index];
  return (
    <>
      {view.detonations.length ? <Sent view={view} /> : null}
      {data ? <Trouble>{error}</Trouble> : <Loading error={error} />}
      {data && data.length > 1 ? (
        <label className="source">
          Recorded in{" "}
          <select value={index} onChange={(event) => setChosen(Number(event.target.value))}>
            {data.map((item, at) => (
              <option key={`${item.file} ${item.plugin}`} value={at}>
                {printable(nameOf(view.files, item.file), 60)} ({item.plugin},{" "}
                {many(item.events.length, "event")})
              </option>
            ))}
          </select>
        </label>
      ) : null}
      {shown ? (
        <Record
          key={index}
          events={shown.events}
          marked={index === named && number ? Number(number) : undefined}
        />
      ) : null}
      {data?.length === 0 ? <p>No behaviour has been recorded yet.</p> : null}
    </>
  );
}

function Sent({ view }: { view: CaseView }) {
  const state = (item: Detonation) => {
    if (item.state === "failed") return `failed: ${printable(item.message, 200)}`;
    return item.state === "finished" ? "finished" : "results not fetched yet";
  };
  const waiting = view.detonations.some((item) => item.state === "running");
  return (
    <section>
      <h2>Runs in your sandbox</h2>
      <ul className="reasons">
        {view.detonations.map((item) => (
          <li key={item.request}>
            {printable(nameOf(view.files, item.file), 80)}
            <span className="soft">
              , {item.plan.seconds} s, network {printable(item.plan.network, 30)}, {state(item)}
            </span>
            {item.other_networks.length ? (
              <Trouble>
                The report names a network that nobody approved:{" "}
                {printable(item.other_networks.join(", "), 200)}
              </Trouble>
            ) : null}
          </li>
        ))}
      </ul>
      {waiting ? (
        <p>
          To fetch the results, run in a terminal:{" "}
          <code>deadduck collect {caseName(view.case.id)}</code>
        </p>
      ) : null}
    </section>
  );
}

function Record({ events, marked }: { events: SampleEvent[]; marked: number | undefined }) {
  const ordered = useMemo(() => inOrder(events), [events]);
  const tree = useMemo(() => processes(events), [events]);
  const names = useMemo(() => new Map(tree.map((item) => [item.number, item.name])), [tree]);
  const [process, setProcess] = useState<number>();
  const [kind, setKind] = useState<(typeof KINDS)[number] | "all">("all");
  const [text, setText] = useState("");
  const at = ordered.findIndex((event) => event.number === marked);
  const [limit, setLimit] = useState(Math.max(PAGE, at + 20));
  const row = useRef<HTMLTableRowElement>(null);
  useEffect(() => {
    row.current?.scrollIntoView({ block: "center" });
  }, []);

  const wanted = text.trim().toLowerCase();
  const found = ordered.filter(
    (event) =>
      (process === undefined || event.process === process) &&
      (kind === "all" || event.kind === kind) &&
      (!wanted ||
        [event.action, event.target, targetOf(event), ...Object.values(event.detail)].some((part) =>
          part.toLowerCase().includes(wanted),
        )),
  );
  return (
    <>
      {tree.length ? (
        <section>
          <h2>Processes</h2>
          <ul className="processes">
            {tree.slice(0, 1000).map((item) => (
              <li
                key={item.number}
                style={{ paddingInlineStart: `${Math.min(item.depth, 10) * 1.4}rem` }}
              >
                <button
                  type="button"
                  aria-pressed={process === item.number}
                  onClick={() => setProcess(process === item.number ? undefined : item.number)}
                >
                  <span>{printable(item.name, 80)}</span>{" "}
                  <span className="soft">{many(item.count, "event")}</span>
                  <code>{printable(targetOf({ kind: "process", target: item.command }), 300)}</code>
                </button>
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <section>
        <h2>What happened</h2>
        <div className="controls">
          <fieldset className="filter">
            <legend className="unseen">Kind of event to show</legend>
            {(["all", ...KINDS] as const).map((name) => (
              <label key={name}>
                <input
                  type="radio"
                  name="kind"
                  checked={kind === name}
                  onChange={() => setKind(name)}
                />
                {name === "all" ? "All" : name}
              </label>
            ))}
          </fieldset>
          <input
            type="text"
            aria-label="Filter events"
            placeholder="Filter"
            value={text}
            onChange={(event) => setText(event.target.value)}
          />
        </div>
        <p className="soft" role="status">
          {many(found.length, "event")}
          {process === undefined ? "" : ` of ${printable(names.get(process) ?? "", 80)}`}
        </p>
        <div className="wide">
          <table>
            <thead>
              <tr>
                <th>Time</th>
                <th>Process</th>
                <th>Action</th>
                <th>What</th>
              </tr>
            </thead>
            <tbody>
              {found.slice(0, limit).map((event) => (
                <tr
                  key={event.number}
                  ref={event.number === marked ? row : undefined}
                  aria-current={event.number === marked ? "true" : undefined}
                >
                  <td className="short">
                    {event.time === null ? "" : `${(event.time / 1000).toFixed(1)} s`}
                  </td>
                  <td>
                    {event.process === null ? "" : printable(names.get(event.process) ?? "", 60)}
                  </td>
                  <td className="short">
                    {event.kind} {printable(event.action, 40)}
                  </td>
                  <td>
                    <code>{printable(targetOf(event), 500)}</code>
                    <Detail event={event} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {found.length > limit ? (
          <p>
            <button type="button" onClick={() => setLimit(limit + PAGE)}>
              Show more
            </button>{" "}
            <span className="soft">{many(found.length - limit, "event")} left</span>
          </p>
        ) : null}
      </section>
    </>
  );
}

function Detail({ event }: { event: SampleEvent }) {
  const parts = Object.entries(event.detail).filter(([, value]) => value !== event.target);
  if (!parts.length) return null;
  const shown = (value: string) => targetOf({ kind: event.kind, target: value });
  return (
    <span className="soft detail">
      {parts
        .map(([name, value]) => `${printable(name, 40)}: ${printable(shown(value), 300)}`)
        .join(", ")}
    </span>
  );
}
