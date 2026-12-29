import { type FormEvent, useEffect, useState } from "react";
import { Account, SignIn } from "./Account.tsx";
import { CasePage } from "./CasePage.tsx";
import { Computer } from "./Computer.tsx";
import { Front } from "./Front.tsx";
import { MeProvider, useAsk, useFocusOnTitle, useMe, useRoute, useSignedOut } from "./hooks.ts";
import { Inbox } from "./Inbox.tsx";
import { anyUnsaved, dropDrafts } from "./notes.ts";
import { Loading, Trouble } from "./parts.tsx";
import { SearchPage } from "./SearchPage.tsx";
import type { Me, Status } from "./types.ts";
import { Wordmark } from "./Wordmark.tsx";

/** Lets people in. Somebody whose session ended gets back to the page as they left it. */
export function App() {
  const me = useAsk<Me>("/me");
  const [name, setName] = useState<string>();
  const [out, setOut] = useState(0); // how many times the answer to signing out was dealt with
  const signedOut = useSignedOut();
  useEffect(() => {
    const ask = (event: BeforeUnloadEvent) => anyUnsaved() && event.preventDefault();
    window.addEventListener("beforeunload", ask);
    return () => window.removeEventListener("beforeunload", ask);
  }, []);
  if (me.refused?.status === 401 && !me.refused.team) return <SignedOut />;
  if (me.data && name === undefined) setName(me.data.name);
  const done = (now: string) => {
    if (name !== undefined && now !== name) {
      dropDrafts(); // or the browser would offer to stay
      location.reload(); // nothing of another's may stay
    }
    setOut(signedOut);
    me.again();
  };
  const away = me.refused?.status === 401 || (name !== "" && signedOut > out);
  if (!me.data) return away ? <SignIn onDone={done} /> : <Loading error={me.error} />;
  return (
    <MeProvider value={me.data}>
      {away ? <SignIn onDone={done} /> : null}
      <div hidden={away}>
        <Desk />
      </div>
    </MeProvider>
  );
}

function Desk() {
  const route = useRoute();
  useFocusOnTitle(route.slice(0, 2).join("/"), route.slice(2).join("/"));
  const status = useAsk<Status>("/status");
  return (
    <>
      <button
        type="button"
        className="skip"
        onClick={() => document.getElementById("main")?.focus()}
      >
        Skip to the content
      </button>
      <Header page={route[0] ?? ""} />
      <main id="main" tabIndex={-1}>
        <Trouble>{status.error}</Trouble>
        {status.data?.problem ? (
          <Trouble>
            DeadDuck cannot analyse files yet: {status.data.problem}.{" "}
            <a href="#/computer">Check this computer</a>
          </Trouble>
        ) : null}
        <Page route={route} status={status.data} />
      </main>
    </>
  );
}

function Page({ route, status }: { route: string[]; status: Status | undefined }) {
  const [page, first = ""] = route;
  if (page === "case" && /^\d+$/.test(first)) {
    return <CasePage key={first} id={Number(first)} rest={route.slice(2)} />;
  }
  if (page === "search") return <SearchPage key={first} text={first} />;
  if (page === "computer") return <Computer />;
  if (page === "account") return <Account />;
  return <Inbox status={status} />;
}

function Header({ page }: { page: string }) {
  const me = useMe();
  const [text, setText] = useState("");
  const search = (event: FormEvent) => {
    event.preventDefault();
    if (text.trim()) location.hash = `#/search/${encodeURIComponent(text.trim())}`;
  };
  return (
    <header className="top">
      <a className="brand" href="#/">
        <img src="/duck.svg" alt="" width="42" height="37" />
        <Wordmark />
      </a>
      <nav aria-label="Pages">
        <a href="#/" aria-current={page === "" ? "page" : undefined}>
          Cases
        </a>
        <a href="#/computer" aria-current={page === "computer" ? "page" : undefined}>
          {me.name ? "Server" : "This computer"}
        </a>
        {me.name ? (
          <a href="#/account" aria-current={page === "account" ? "page" : undefined}>
            {me.name}
          </a>
        ) : null}
      </nav>
      {/* biome-ignore lint/a11y/useSemanticElements: <search> is not known to every browser. */}
      <form role="search" onSubmit={search}>
        <input
          type="search"
          aria-label="Search all cases"
          placeholder="Name, address, hash or finding"
          value={text}
          onChange={(event) => setText(event.target.value)}
        />
        <button type="submit">Search</button>
      </form>
    </header>
  );
}

function SignedOut() {
  return (
    <Front>
      <h1>Open DeadDuck from the terminal</h1>
      <p>
        This page works only with the address that <code>deadduck gui</code> shows, because that
        address holds the key to your cases. Copy it from the terminal and open it here.
      </p>
    </Front>
  );
}
