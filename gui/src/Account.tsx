import { type FormEvent, type ReactNode, useState } from "react";
import { signInAs, signOut } from "./api.ts";
import { Front } from "./Front.tsx";
import { useAction, useMe, useTitle } from "./hooks.ts";
import { Trouble } from "./parts.tsx";

const SHORTEST = 15; // the server refuses what is shorter

/** Signing in with a password, or choosing one with a code. */
export function SignIn({ onDone }: { onDone: (name: string) => void }) {
  const [withCode, setWithCode] = useState(false);
  return (
    <Front>
      <h1>{withCode ? "Choose a password" : "Sign in to DeadDuck"}</h1>
      {withCode ? <Code onDone={onDone} /> : <Password onDone={onDone} />}
      <p>
        <button type="button" className="link" onClick={() => setWithCode(!withCode)}>
          {withCode ? "I have a password already" : "I have a code and no password yet"}
        </button>
      </p>
    </Front>
  );
}

function Password({ onDone }: { onDone: (name: string) => void }) {
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  return (
    <Asked
      action="Sign in"
      send={async () => onDone(await signInAs("POST", "/session", { name, password }))}
    >
      <Field label="Name" value={name} onChange={setName} complete="username" />
      <Secret label="Password" value={password} onChange={setPassword} />
    </Asked>
  );
}

function Code({ onDone }: { onDone: (name: string) => void }) {
  const [code, setCode] = useState("");
  const [password, setPassword] = useState("");
  return (
    <Asked
      action="Save the password"
      send={async () =>
        onDone(await signInAs("POST", "/session", { code: code.trim(), new: password }))
      }
    >
      <Field label="Code" value={code} onChange={setCode} complete="one-time-code" />
      <Secret label="New password" value={password} onChange={setPassword} fresh />
    </Asked>
  );
}

/** Who is signed in, a new password, and the way out. */
export function Account() {
  const me = useMe();
  useTitle("Your account");
  const [password, setPassword] = useState("");
  const [fresh, setFresh] = useState("");
  const [done, setDone] = useState(false);
  const change = async () => {
    setDone(false);
    await signInAs("PUT", "/password", { name: me.name, password, new: fresh });
    setPassword("");
    setFresh("");
    setDone(true);
  };
  return (
    <>
      <div className="heading">
        <div>
          <h1>{me.name}</h1>
          <p className="soft">
            {me.role === "reader"
              ? "You can read the cases that others share with you."
              : "You can open cases, and work on those that others share with you."}
          </p>
        </div>
        <button type="button" onClick={signOut}>
          Sign out
        </button>
      </div>
      <section className="card">
        <h2>Change your password</h2>
        <p className="soft">This signs you out everywhere else.</p>
        <Asked action="Change it" send={change}>
          <input type="text" hidden readOnly autoComplete="username" value={me.name} />
          <Secret label="Password now" value={password} onChange={setPassword} />
          <Secret label="New password" value={fresh} onChange={setFresh} fresh />
        </Asked>
        <p role="status">{done ? "Your password is changed." : ""}</p>
      </section>
    </>
  );
}

function Asked(props: { action: string; send: () => Promise<void>; children: ReactNode }) {
  const [run, { busy, error }] = useAction();
  const submit = (event: FormEvent) => {
    event.preventDefault();
    run(props.send);
  };
  return (
    <form className="stacked" onSubmit={submit}>
      {props.children}
      <Trouble>{error}</Trouble>
      <button type="submit" className="main" disabled={busy}>
        {props.action}
      </button>
    </form>
  );
}

interface FieldProps {
  label: string;
  value: string;
  onChange: (value: string) => void;
}

function Field({ label, value, onChange, complete }: FieldProps & { complete: string }) {
  return (
    <label>
      {label}
      <input
        type="text"
        required
        autoComplete={complete}
        autoCapitalize="none"
        spellCheck={false}
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
    </label>
  );
}

function Secret({ label, value, onChange, fresh = false }: FieldProps & { fresh?: boolean }) {
  const [shown, setShown] = useState(false);
  return (
    <div className="secret">
      <label>
        {label}
        <input
          type={shown ? "text" : "password"}
          required
          minLength={fresh ? SHORTEST : undefined}
          maxLength={200}
          autoComplete={fresh ? "new-password" : "current-password"}
          spellCheck={false}
          value={value}
          onChange={(event) => onChange(event.target.value)}
        />
      </label>
      <button type="button" aria-pressed={shown} onClick={() => setShown(!shown)}>
        {shown ? "Hide" : "Show"}
      </button>
      {fresh ? <p className="soft">At least {SHORTEST} characters, such as four words.</p> : null}
    </div>
  );
}
