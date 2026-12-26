# Running a file in a sandbox

Some files show what they do only when they run. DeadDuck never runs them on your computer. It can send one to a [CAPE](https://github.com/kevoreilly/CAPEv2) sandbox on **another machine**, wait, and put the results into the case.

**This has been tested only against an imitation of CAPE, not against a real one.** Try it first with a harmless file.

## Set it up

You need a sandbox first. [Setting up the lab](lab.md) says how to build one that cannot reach the rest of your network.

Write the file `sandbox.toml` in your DeadDuck folder (`~/.local/share/deadduck` unless you chose another):

```toml
[cape]
address = "http://192.168.56.10:8000"
token = "the API token from CAPE"

[cape.routes]            # what CAPE calls each kind of network
simulated = "inetsim"
off = "drop"
# live = "vpn0"          # leave this out to forbid real internet access
```

Then run `chmod 600` on it, because it holds the token. DeadDuck refuses the file otherwise.

- **The address must be on your own network.** DeadDuck refuses to send a sample to an address on the internet.
- **Use `https://` if anyone else is on that network.** Over `http://`, they can read the token and the samples. If your sandbox has its own certificate authority, add `certificate = "/path/to/ca.pem"`. An SSH tunnel to `127.0.0.1` works too.
- In CAPE's `api.conf`, turn on `filecreate`, `taskstatus`, `taskview`, `taskdelete`, `taskreport`, `taskpcap`, `payloadfiles`, `taskdropped` and `cuckoostatus`.

## Run a file

```
deadduck detonate 3fa85f
```

DeadDuck shows the plan and asks. Nothing is sent before you agree. See [approvals](safe-handling.md#approvals).

| Option | Meaning |
|---|---|
| `--network simulated` | Fake internet services. This is the default |
| `--network off` | No network |
| `--network live` | The real internet. Only if you set a route for it, and only after you type `live` |
| `--seconds 200` | How long to watch, from 30 to 1800 |
| `--machine win10` | A certain guest. Otherwise CAPE chooses |

The file keeps its name, because malware sometimes checks it. Unusual letters are replaced.

You can press Ctrl-C while you wait. The sandbox carries on, and `deadduck collect 1` fetches the results of case 1 later.

## What comes back

- The report, the network traffic, and the files that CAPE took out of memory or found on the disk. Each joins the case below the file you ran, and is analysed like any other file.
- The **Behaviour** tab of the web interface shows which process started which, and what each one did in order. A finding about behaviour leads to the event behind it.
- What was not there is listed. A sandbox can have some of these turned off.
- **DeadDuck checks the network twice.** Right after sending, it asks CAPE which route the task has, and deletes the task if it is not the approved one or if CAPE does not say. A task that has already begun may go on, so choose a harmless default route in CAPE's `routing.conf`. DeadDuck also warns if the finished report names another one.

A quiet run proves nothing. Malware can notice a sandbox and do nothing there.
