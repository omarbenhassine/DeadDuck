import { type FormEvent, useState } from "react";
import { ask } from "./api.ts";
import { useAction, useAsk, useMe } from "./hooks.ts";
import { Loading, Trouble } from "./parts.tsx";
import type { Access, CaseView, Member, Person } from "./types.ts";

const MEANING: Record<Access, string> = {
  reader: "reads it",
  editor: "also works on it",
  owner: "also shares and deletes it",
};

/** Who may do what with the case. Owners can change that. */
export function People({ view, again }: { view: CaseView; again: () => void }) {
  const me = useMe();
  const path = `/cases/${view.case.id}/members`;
  const members = useAsk<Member[]>(path);
  const [run, { busy, error }] = useAction();
  const mine = view.access === "owner";
  const give = (name: string, access: Access | null) =>
    run(async () => {
      await ask("PUT", path, { name, access });
      members.again();
      if (name === me.name) again(); // what this page offers depends on it
    });
  return (
    <section>
      <h2>People</h2>
      <Trouble>{error || members.error}</Trouble>
      {members.data || members.error ? null : <Loading error="" />}
      <table className="people">
        <thead>
          <tr>
            <th>Name</th>
            <th>May do this</th>
            {mine ? <th>Change</th> : null}
          </tr>
        </thead>
        <tbody>
          {members.data?.map((member) => (
            <tr key={member.name}>
              <td>
                {member.name}
                {member.name === me.name ? " (you)" : ""}
                {member.active ? "" : ", switched off"}
              </td>
              <td>
                {mine ? (
                  <Choice
                    label={`What ${member.name} may do`}
                    value={member.access}
                    disabled={busy}
                    onChange={(access) => give(member.name, access)}
                  />
                ) : (
                  `${member.access}: ${MEANING[member.access]}`
                )}
              </td>
              {mine ? (
                <td>
                  <button
                    type="button"
                    disabled={busy}
                    aria-label={`Take the case from ${member.name}`}
                    onClick={() => give(member.name, null)}
                  >
                    Remove
                  </button>
                </td>
              ) : null}
            </tr>
          ))}
        </tbody>
      </table>
      {mine && members.data ? <Add members={members.data} busy={busy} give={give} /> : null}
    </section>
  );
}

function Add(props: {
  members: Member[];
  busy: boolean;
  give: (name: string, access: Access) => Promise<void>;
}) {
  const people = useAsk<Person[]>("/people");
  const [name, setName] = useState("");
  const [access, setAccess] = useState<Access>("reader");
  const there = new Set(props.members.map((member) => member.name));
  const others = people.data?.filter((person) => !there.has(person.name)) ?? [];
  const chosen = others.find((person) => person.name === name);
  if (!others.length) {
    return (
      <p className="soft">{people.data ? "Everybody has this case already." : people.error}</p>
    );
  }
  const add = (event: FormEvent) => {
    event.preventDefault();
    if (chosen) {
      const least = chosen.role === "reader" ? "reader" : access;
      props.give(name, least).then(() => setName(""));
    }
  };
  return (
    <form className="share card" onSubmit={add}>
      <label>
        Share with
        <select value={chosen ? name : ""} onChange={(event) => setName(event.target.value)}>
          <option value="">Choose somebody</option>
          {others.map((person) => (
            <option key={person.name}>{person.name}</option>
          ))}
        </select>
      </label>
      {chosen?.role === "reader" ? (
        <p>{name} can only read cases.</p>
      ) : (
        <Choice label="as" value={access} onChange={setAccess} shown />
      )}
      <button type="submit" className="main" disabled={props.busy || !chosen}>
        Share
      </button>
    </form>
  );
}

function Choice(props: {
  label: string;
  value: Access;
  onChange: (value: Access) => void;
  disabled?: boolean;
  shown?: boolean;
}) {
  return (
    <label>
      <span className={props.shown ? "" : "unseen"}>{props.label}</span>
      <select
        value={props.value}
        disabled={props.disabled}
        onChange={(event) => props.onChange(event.target.value as Access)}
      >
        {(Object.keys(MEANING) as Access[]).map((access) => (
          <option key={access} value={access}>
            {access}: {MEANING[access]}
          </option>
        ))}
      </select>
    </label>
  );
}
