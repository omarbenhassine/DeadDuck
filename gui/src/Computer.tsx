import { useAsk, useMe, useTitle } from "./hooks.ts";
import { Trouble } from "./parts.tsx";
import { printable } from "./text.ts";
import type { Check } from "./types.ts";

export function Computer() {
  const title = useMe().name ? "Server" : "This computer";
  useTitle(title);
  const { data, error } = useAsk<Check[]>("/health");
  const ready = data?.every((check) => check.ok || !check.required);
  return (
    <>
      <h1>{title}</h1>
      <Trouble>{error}</Trouble>
      <p role="status">
        {data
          ? ready
            ? "DeadDuck is ready."
            : "DeadDuck cannot analyse files yet. Fix what is marked below."
          : error
            ? ""
            : "Checking. This takes a few seconds."}
      </p>
      <ul className="checks">
        {data?.map((check) => (
          <li key={check.name} className={check.ok ? "ok" : check.required ? "bad" : "note"}>
            <strong>{check.name}</strong>
            <span className="soft">{check.ok ? "Fine" : check.required ? "Missing" : "Note"}</span>
            <span>{printable(check.detail, 500)}</span>
            {check.ok ? null : <span>{check.fix}</span>}
          </li>
        ))}
      </ul>
    </>
  );
}
