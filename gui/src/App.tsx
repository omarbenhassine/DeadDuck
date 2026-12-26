import { type FormEvent, useState } from "react";
import { CasePage } from "./CasePage.tsx";
import { Computer } from "./Computer.tsx";
import { useAsk, useRoute } from "./hooks.ts";
import { Inbox } from "./Inbox.tsx";
import { Trouble } from "./parts.tsx";
import { SearchPage } from "./SearchPage.tsx";
import type { Status } from "./types.ts";

export function App() {
  const route = useRoute();
  const status = useAsk<Status>("/status");
  if (status.signedOut) return <SignedOut />;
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
  return <Inbox status={status} />;
}

function Header({ page }: { page: string }) {
  const [text, setText] = useState("");
  const search = (event: FormEvent) => {
    event.preventDefault();
    if (text.trim()) location.hash = `#/search/${encodeURIComponent(text.trim())}`;
  };
  return (
    <header className="top">
      <a className="brand" href="#/">
        <img src="/icon.svg" alt="" width="26" height="26" />
        DeadDuck
      </a>
      <nav aria-label="Pages">
        <a href="#/" aria-current={page === "" ? "page" : undefined}>
          Cases
        </a>
        <a href="#/computer" aria-current={page === "computer" ? "page" : undefined}>
          This computer
        </a>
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
    <main className="signed-out">
      <h1>Open DeadDuck from the terminal</h1>
      <p>
        This page works only with the address that <code>deadduck gui</code> shows, because that
        address holds the key to your cases. Copy it from the terminal and open it here.
      </p>
    </main>
  );
}
