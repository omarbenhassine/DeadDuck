# DeadDuck

DeadDuck is a private malware analysis workspace for blue teams. The goal is to take any suspicious file, follow every stage hidden inside it, and give a verdict in which each finding links to evidence you can check.

**Status: early development.** Only the project setup exists. DeadDuck cannot analyse files yet, so do not use it on real samples.

## Principles

- Every sample is treated as hostile, including to the tools that read it.
- Nothing leaves your computer by default.
- "No threat found" never means "safe", and failed checks are always shown.
- AI is optional and never decides a verdict.
- DeadDuck is defensive. It does not create, alter or deploy malware.

## Development

You need Git and [uv](https://docs.astral.sh/uv/). uv installs a suitable Python version if you lack one.

```sh
uv sync
uv run deadduck --version
uv run pytest
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before making changes, and [docs/safe-handling.md](docs/safe-handling.md) before going near a real sample. Design decisions are in [docs/decisions](docs/decisions).

## Licence

[MIT](LICENSE)
