import { Glyph, Sign } from "./parts.tsx";
import { LeftOut } from "./sections.tsx";
import { many, printable } from "./text.ts";
import { nameOf } from "./tree.ts";
import type { CaseView, Progress, Run, ToDo } from "./types.ts";

const MAX_ROWS = 1000;
const OUTCOMES: Record<string, string> = {
  ok: "Done",
  incomplete: "Saw only a part",
  failed: "Failed",
  "timed-out": "Ran out of time",
  skipped: "Skipped",
};

/** Every check that ran, and while others are at work, what is left. */
export function Checks({ view, now }: { view: CaseView; now: Progress }) {
  const active = now.work.phase !== "idle";
  const cut = view.runs.filter((run) => run.outcome !== "ok").length;
  return (
    <>
      {view.to_do.length ? (
        <section>
          <h2>{active ? "Checks to come" : "Checks that have not run"}</h2>
          <Steps view={view} runs={[]} phase={now.work.phase} />
        </section>
      ) : null}
      <section>
        <div className="controls">
          <h2>Checks that ran</h2>
          <span className="soft">
            {many(view.runs.length, "check")}
            {cut ? `, ${cut} not to the end` : view.runs.length ? ", all to the end" : ""}
          </span>
        </div>
        <div className="wide">
          <table>
            <thead>
              <tr>
                <th>Check</th>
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
                  <td className="short">
                    <span className={run.outcome === "ok" ? "outcome ok" : "outcome cut"}>
                      <Mark ok={run.outcome === "ok"} />
                      {OUTCOMES[run.outcome] ?? run.outcome}
                    </span>
                  </td>
                  <td className="short">{run.seconds.toFixed(1)} s</td>
                  <td>{printable(run.message, 300)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <LeftOut count={view.runs.length - MAX_ROWS} />
      </section>
    </>
  );
}

/** The checks one by one, as they are done. It stands where the reasons will be. */
export function Live({ view, now }: { view: CaseView; now: Progress }) {
  return (
    <section>
      <h2>Checks</h2>
      <Steps view={view} runs={view.runs} phase={now.work.phase} />
    </section>
  );
}

function Mark({ ok }: { ok: boolean }) {
  return ok ? <Glyph name="check" /> : <Sign result="suspicious" height={16} />;
}

function Steps(props: { view: CaseView; runs: Run[]; phase: Progress["work"]["phase"] }) {
  const { view, runs, phase } = props;
  const name = (file: string) => printable(nameOf(view.files, file), 60);
  const left = view.to_do.filter((item) => !item.running);
  const saying = (item: ToDo) => {
    if (item.running) return "Running now";
    if (phase === "idle") return item.slow ? "A slower check, not run yet" : "Not run yet";
    return item.slow && phase !== "slow"
      ? "Slower check, waits for the quick ones"
      : "Waiting for its turn";
  };
  const row = (item: ToDo) => (
    <li key={`${item.plugin} ${item.file}`} className={item.running ? "running" : "waiting"}>
      <Sign result={null} />
      <strong>{item.plugin}</strong>
      <span className="soft">
        {saying(item)}, on {name(item.file)}
      </span>
    </li>
  );
  return (
    <>
      <ul className="steps">
        {/* First, because a case can have thousands of checks. */}
        {view.to_do.filter((item) => item.running).map(row)}
        {runs.slice(-MAX_ROWS).map((run) => (
          <li key={`${run.plugin} ${run.file}`} className={run.outcome === "ok" ? "ok" : "cut"}>
            <Mark ok={run.outcome === "ok"} />
            <strong>{run.plugin}</strong>
            <span className="soft">
              {OUTCOMES[run.outcome] ?? run.outcome} in {run.seconds.toFixed(1)} s, on{" "}
              {name(run.file)}
            </span>
          </li>
        ))}
        {left.slice(0, MAX_ROWS).map(row)}
      </ul>
      <LeftOut count={Math.max(runs.length - MAX_ROWS, 0) + Math.max(left.length - MAX_ROWS, 0)} />
    </>
  );
}
