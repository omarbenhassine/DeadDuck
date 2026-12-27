import { useState } from "react";
import { useAsk, useMe, useTitle } from "./hooks.ts";
import { Glyph, Sign, Trouble } from "./parts.tsx";
import { printable } from "./text.ts";
import type { Check } from "./types.ts";

export function Computer() {
  const title = useMe().name ? "Server" : "This computer";
  useTitle(title);
  const [turn, setTurn] = useState(0);
  return (
    <>
      <div className="heading">
        <h1>{title}</h1>
        <button type="button" onClick={() => setTurn(turn + 1)}>
          Check again
        </button>
      </div>
      {/* A new key starts from nothing, so that an old answer never passes for a new one. */}
      <Health key={turn} />
    </>
  );
}

function Health() {
  const { data, error } = useAsk<Check[]>("/health");
  return (
    <>
      <Trouble>{error}</Trouble>
      <div role="status">
        {data ? <Ready checks={data} /> : error ? null : "Checking. This takes a few seconds."}
      </div>
      {data ? (
        <ul className="checks">
          {[...data]
            .sort((one, other) => rank(one) - rank(other))
            .map((check) => (
              <Line key={check.name} check={check} />
            ))}
        </ul>
      ) : null}
    </>
  );
}

/** What needs work comes first. */
function rank(check: Check): number {
  return check.ok ? 2 : check.required ? 0 : 1;
}

function Ready({ checks }: { checks: Check[] }) {
  const ready = checks.every((check) => check.ok || !check.required);
  const passed = checks.filter((check) => check.ok).length;
  return (
    <div className="verdict health">
      {ready ? <Glyph name="check" /> : <Sign result="suspicious" height={36} />}
      <p>
        <strong>{ready ? "DeadDuck is ready" : "DeadDuck cannot analyse files yet"}</strong>
        <span>
          {ready
            ? passed === checks.length
              ? `All ${passed} checks passed.`
              : `${passed} of ${checks.length} checks passed. The rest is advice.`
            : "Fix what is marked as a problem, then check again."}
        </span>
      </p>
    </div>
  );
}

function Line({ check }: { check: Check }) {
  const [kind, word] = check.ok
    ? ["ok", "Fine"]
    : check.required
      ? ["bad", "Problem"]
      : ["note", "Note"];
  return (
    <li>
      <strong>{check.name}</strong>
      <span className={kind}>
        {check.ok ? <Glyph name="check" /> : <Sign result="suspicious" />}
        {word}
      </span>
      <div>
        <p>{printable(check.detail, 500)}</p>
        {check.ok ? null : <p className="fix">{check.fix}</p>}
      </div>
    </li>
  );
}
