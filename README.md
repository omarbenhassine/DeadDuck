# DeadDuck

DeadDuck is a private malware analysis workspace for blue teams. The goal is to take any suspicious file, follow every stage hidden inside it, and give a verdict in which each finding links to evidence you can check.

**Status: early development.** DeadDuck can scan files in the browser and from the command line, but how much real malware it catches has not been measured. See the reviews of [phase 2](docs/reviews/phase-2.md), [phase 3](docs/reviews/phase-3.md), [phase 4](docs/reviews/phase-4.md) and [phase 5](docs/reviews/phase-5.md). Do not rely on its verdicts.

It reads programs for Windows, Linux and macOS, Android apps, .NET, Office and PDF documents, email, shortcuts, scripts, web pages, installers, archives and the firmware of devices. [What DeadDuck can read](docs/file-types.md) has the details.

```console
$ deadduck scan invoice.zip
Case 0001   invoice.zip   6 files   19 s

VERDICT  ×× Malicious   confidence: medium
  + File name has a harmless-looking ending before its real one               F-1     high
  + Downloads code and runs it at once, without saving it                     F-6     high
  + Starts PowerShell with an encoded command, which hides what it does       F-5     high

NOT CHECKED
  ! locked.zip: archive saw only a part: 1 of 1 files are password-protected, and no password fits

NEXT  deadduck show F-1
```

`deadduck gui` opens the same in a browser: drop files, follow the checks, click a reason to see the bytes behind it, compare with earlier cases, and write a report.

The [quick start](docs/quick-start.md) installs DeadDuck, also on a computer without a network. [How DeadDuck reaches a verdict](docs/verdicts.md) explains the rules. `deadduck --help` lists all commands, and every command offers `--json`.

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
npm --prefix gui ci && npm --prefix gui run build   # the web interface, needs Node.js 22
uv run pytest
```

Read [CONTRIBUTING.md](CONTRIBUTING.md) before making changes, and [docs/safe-handling.md](docs/safe-handling.md) before going near a real sample. Design decisions are in [docs/decisions](docs/decisions).

## Licence

[MIT](LICENSE). [Licences of the components](docs/licences.md) lists what DeadDuck builds on.
