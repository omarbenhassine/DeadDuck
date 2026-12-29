# Contributing

## Rules that never bend

1. **Never commit live malware**, even in an encrypted archive. Tests use harmless or synthetic files only.
2. **The core never parses sample bytes.** It may store and hash them. Anything that interprets a sample runs in an isolated worker.
3. **Clients hold no safety logic.** The CLI, GUI, API and MCP server all go through the core.
4. **DeadDuck stays defensive.** Changes that create or improve malware are not accepted.

## Making a change

1. Create a branch and keep the change small enough to review in one sitting.
2. Add or update tests.
3. Run the checks below.
4. Open a pull request. All checks must pass before it merges.

```sh
uv run ruff format
uv run ruff check
uv run mypy
uv run pytest
uv run python tools/check_repo_files.py
uv run python tools/check_components.py
```

The web interface is in `gui` and needs Node.js 22 or newer. After a change there, run this in that folder:

```sh
npm ci
npm run check
npm test
npm run build
npx playwright install chromium
npm run e2e
```

`deadduck gui` shows what `npm run build` made. Texts from samples go through `printable` in `gui/src/text.ts`, and never into HTML.

After a change to the installer, build one and try it. This needs Docker, takes about 10 minutes, and must not run next to other tests with Docker:

```sh
uv run python tools/make_bundle.py
uv run pytest -m installer
```

## Adding a dependency or tool

List it in `components.toml` with its licence and where you read it. Only permissive licences can be integrated. GPL, AGPL and similar tools must stay separate programs that users download themselves. If a part has other libraries built into it, add them to `tools/licences.toml`. A test fails when such a part gets a new version, so that somebody looks again.

## Adding a binary test file

Make it yourself, keep it harmless, and list its hash and origin in `tests/fixtures/allowed.toml`. Prefer generating it inside the test.

## Recording a design decision

Copy the format of an existing file in `docs/decisions`. Write one when a change affects the architecture, a safety boundary or a major dependency.
