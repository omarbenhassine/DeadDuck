# 3. Serve the web interface from the analyst's own computer

Status: accepted for phase 2. Date: 2026-12-26.

## Decision

`deadduck gui` starts a small web server that listens on `127.0.0.1` only. It is built on Python's own `http.server`. The page is written in TypeScript and React and talks to the core through a local HTTP interface under `/api`.

Every request for data needs a token that is new at each start. The server also refuses requests that name another host or come from another website.

## Why

- A browser works the same on Linux and on Windows through WSL2.
- Samples can try to attack whatever shows them. A page can switch off scripts, outside content and HTML from samples with one policy that the browser enforces.
- The token travels in the part of the address after `#`, which browsers keep to themselves. There is no cookie, so another website cannot make the browser act for the analyst.
- The server handles one analyst and about twenty kinds of request. A web framework would add packages to review and update for little gain.

## Cost

- `http.server` is not made for the open internet. This server must never listen on other addresses. Several analysts will need another one.
- Building DeadDuck now needs Node.js. Using it does not.
- Another program that runs as the same user can read the token and the cases. It could read the folder with the cases anyway.

## Consequences

- The page decides nothing about safety. The core gives the same answers to the command line and to the page.
- Texts from samples reach the page as data and are shown with invisible characters spelled out. The browser tests fail if such a text starts a script or loads anything.
- Bytes of samples are always sent as a file to save, never as something that a browser opens.
