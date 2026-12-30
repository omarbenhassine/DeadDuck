# Troubleshooting

Start with this command. It finds most problems of the computer, and says how to fix each one:

```sh
deadduck doctor
```

| Your problem | Go to |
|---|---|
| The installer stops | [Installing](#installing) |
| `deadduck doctor` shows `×` or `!` | [The computer check](#the-computer-check) |
| Something is slow, missing or not checked | [Scanning](#scanning) |
| The page in the browser does not work | [Web interface](web-interface.md#if-something-does-not-work) |
| You use Windows | [Windows](#windows) |
| You cannot open old cases | [Cases and updates](#cases-and-updates) |
| You ran a sample by mistake | **[If something goes wrong](safe-handling.md#if-something-goes-wrong).** Do that first |

The command line guide has [a table of all other messages](cli.md#troubleshooting).

## Installing

If the installer stops with a message that ends in "Nothing was changed", fix the cause and run it again. You can also run it again after it was interrupted.

| Message | Do this |
|---|---|
| `Docker is missing` | Install [Docker Engine](https://docs.docker.com/engine/install/) |
| `Docker does not answer` | Start it with `sudo systemctl start docker`. If it runs already, your user may not use it: see [below](#permission-denied-from-docker) |
| `run this as the user who will analyse files, not as root` | Run `install.sh` without `sudo`. It asks for `sudo` itself when it needs it |
| `Docker needs ... MB` or `DeadDuck needs ... MB` | Make room on that drive. `docker system df` shows what Docker uses |
| `this copy is damaged` | Copy or download the installer again, and [check it](verify.md) |
| `DeadDuck is running, or another installer is` | Press Ctrl-C where `deadduck gui` runs, let scans end, and close AI programs that use DeadDuck |
| `... exists and is not DeadDuck` | Something else has that name. Move it away, or choose another folder with `--prefix` |
| `the isolation layer was not allowed` | `sudo` was refused or failed. Run the installer again as somebody who may use `sudo` |

**`deadduck: command not found`** after the installation: open a new terminal. If that does not help, add `~/.local/bin` to your `PATH`.

### Permission denied from Docker

Your user may not use Docker yet. Follow [Docker's steps after installing](https://docs.docker.com/engine/install/linux-postinstall/), then log out and in again. Check it with `docker version`, which must show a part named "Server".

**Whoever may use Docker has the power of an administrator** on this computer. [Known problems](known-problems.md#whoever-may-use-docker-has-the-power-of-an-administrator)

## The computer check

`✓` is good, `×` must be fixed, and `!` is only advice.

| Line | What to do |
|---|---|
| `× Linux` | DeadDuck needs Linux. On Windows, use it inside WSL2 |
| `! Disk space` | Keep at least 5 GB free |
| `! Memory` | With less than 8 GB, checks of large programs may not finish |
| `× Docker` | Install or start Docker. For "permission denied", see [above](#permission-denied-from-docker) |
| `× Analysis tools` | Some tools are missing in Docker, for example after `docker system prune --all`. Run the installer again. It keeps your cases |
| `× Isolation` | A test worker could not start. On Ubuntu and Debian, the security profile is often the reason. Run the installer again, and let it use `sudo` |

DeadDuck cannot analyse files while a line has `×`. You can still read the cases that you have.

## Scanning

**It takes long.** Quick checks come first, so you can already read their results. The slower checks can take up to 15 minutes for each large program. `--quick`, or **Leave out the slower checks** in the browser, leaves them out.

**Something was not checked.** Each case lists its gaps. The text says why:

| The gap says | Do this |
|---|---|
| `password-protected, and no password fits` | [`deadduck add-password`](cli.md#add-password), or type it in the browser |
| `has not run` | [`deadduck resume`](cli.md#resume), or **Continue** in the browser |
| `more than ... levels deep`, `files` or `MB` | `deadduck resume` with [a higher limit](cli.md#work-options) |
| `no detailed check exists for this kind of file` | Look at the file by hand. [What DeadDuck can read](file-types.md) |
| A check failed or ran out of time | Run `deadduck resume` once. If it fails again, run `deadduck doctor`. Too little memory is a common reason |

**"Nothing stands out", but you doubt the file.** Trust your doubt. DeadDuck reads files and does not run them, and [nobody has measured how much it misses](known-problems.md). Look at the contents, ask the sender in another way, or use [a sandbox](sandbox.md).

**A harmless file has findings to check.** That happens. Installers and administrators' scripts do some of the same things as malware. Look at the evidence, and leave the finding out of your report. If you may share the file and it is harmless, [open an issue](https://github.com/omarbenhassine/deadduck/issues).

**Your antivirus deletes the file before DeadDuck sees it.** Do not turn antivirus off on your everyday computer. Move the file in a ZIP with a password to [a separate computer](safe-handling.md), and scan the ZIP there. Give its password with [`deadduck add-password`](cli.md#add-password).

## Windows

Every command belongs in the **Ubuntu** window, not in PowerShell. DeadDuck was tried on one Windows computer only.

| Problem | Do this |
|---|---|
| `deadduck` or `docker` is not found | Check that you are inside Ubuntu, and that Docker Engine is installed there. Docker Desktop is untested |
| `System has not been booted with systemd` | [Turn on systemd in WSL](https://learn.microsoft.com/windows/wsl/systemd), then start Docker again |
| No browser opens | Copy the whole address from the terminal into a browser on Windows |
| Your file is on the Windows drive | Drive `C:` is `/mnt/c` in Ubuntu: `deadduck scan /mnt/c/Users/YOU/Downloads/file.zip`. In the browser, drop it as usual |
| The disk fills up | Ubuntu's files are in one large file, usually on `C:`. `deadduck doctor` shows how much room `C:` has |

## Cases and updates

| Problem | Do this |
|---|---|
| Your cases are gone, and DeadDuck said `Made a new, empty workspace in ...` | It looked in another folder. Check `--home` and `DEADDUCK_HOME`. Your cases are still where they were, usually in `~/.local/share/deadduck` |
| The new version does not work | [Go back](quick-start.md#go-back-after-a-bad-update). Read there first which cases you could lose |
| The key is missing, or the database is damaged | [Put the folder back from a backup](backup.md#if-something-is-wrong) |
| `The disk is full` | Make room, then run `deadduck resume`. What was finished is kept |

## Ask for help

First look at the [known problems](known-problems.md). Then [open an issue](https://github.com/omarbenhassine/deadduck/issues) with:

1. What you did, what you expected, and what happened, with the exact message
2. The output of `deadduck --version` and `deadduck doctor`
3. The outcome of the check that failed, from the tab **Checks** in the browser

**Issues are public.** Never attach a sample, a report or an export. Leave out names, addresses and hashes that belong to your organisation. For a flaw that could put analysts at risk, follow the [security policy](../SECURITY.md) instead.
