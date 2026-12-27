# Writing a plugin

A plugin looks at one file and returns one result. It runs in its own isolated container with no network, and it cannot see anything else.

## What it needs

Three files in a folder:

- `plugin.toml`, the manifest
- `Dockerfile`, starting from DeadDuck's worker image
- The program itself, in any language

The [example plugin](../tests/isolation/example_plugin) is a complete one.

### Manifest

```toml
name = "example"
version = "1.0.0"                 # change it whenever results could change
contract = 1                      # the version of the rules on this page
accepts = ["windows/exe", "text/*"]
level = "L1"                      # L0 identify, L1 inspect, L2 extract, L4 deep dive
licence = "MIT"
produces = ["finding", "artefact"]  # also: "type", "facts", "indicator", "event"
network = "none"                  # nothing else is allowed
command = ["python", "-I", "/plugin/example.py"]
slow = false                      # optional: run after the quick checks
on_request = false                # optional: run only on a file that the analyst names
optional = false                  # optional: off unless DEADDUCK_OPTIONAL names the plugin

[limits]                          # optional: these are the defaults
seconds = 60
memory_mb = 1024
output_mb = 256
files = 1000
processors = 2
```

DeadDuck refuses a manifest with an unknown setting, and a plugin that asks for more than the analyst's settings allow.

## What it does

1. Read the file from `/in/sample`.
2. Read the last command-line argument. It is JSON with `contract`, `type` (the file's type, or null), `limits` (from the manifest) and `options`.
3. Write extracted files anywhere under `/out/files`.
4. Write `/out/result.json` and exit with code 0.

In Python, the `deadduck_plugin` module does steps 2 to 4 for you.

## The result

Only `contract` is required.

```json
{
  "contract": 1,
  "incomplete": "why something could not be seen, or empty",
  "type": "windows/exe",
  "facts": {"sections": 5},
  "findings": [{
    "claim": "Starts PowerShell with an encoded command",
    "severity": "high",
    "confidence": "high",
    "attack": ["T1059.001"],
    "evidence": [{"kind": "offset", "start": 1142, "length": 386}]
  }],
  "indicators": [{"kind": "domain", "value": "example.test", "context": "in the command"}],
  "files": [{"path": "000000", "name": "stage2.js", "how": "decoded"}]
}
```

- **Severity** is `info`, `low`, `medium` or `high`. **Confidence** is `low`, `medium` or `high`. A finding with both at `high` comes first in the case, so keep that for what no ordinary file contains.
- **Evidence** is an `offset` with a length, a `line` counted from 1, a `function` address, or an `event` in the same result, counted from 0.
- **`rule`**, optional in a finding, names the detection rule behind it.
- **`reassuring`**, optional in a finding of severity `info`, marks something that speaks against the file being malicious, such as a valid signature. It is shown apart from the findings to check, and removes none of them.
- **`files`** gives an extracted file its real name and says how it was obtained: `extracted`, `decoded` or `unpacked`. Write the file itself under a name you choose, because a name from a sample may be hostile.

A plugin that reads what a sample did, such as a sandbox report, can also return `events`:

```json
"events": [
  {"kind": "process", "action": "start", "target": "powershell -w hidden", "time": 120,
   "process": 2, "parent": 1, "detail": {"image": "powershell.exe"}},
  {"kind": "network", "action": "connect", "target": "192.0.2.7:443", "time": 900, "process": 2}
]
```

- **`kind`** is `process`, `file`, `registry`, `network` or `system`.
- **`time`** counts milliseconds since the sample started.
- **`process`** is a number the plugin gives each process, not the number the system gave it, because systems use those again. Every `start` needs one.
- A result holds up to 10,000 events. If there were more, keep the telling ones and say so in `incomplete`.

If the file is a report about another file, put the SHA-256 of that file in the facts as `report_on`. When no such file is in the case, the findings are shown but do not count among those to check.

DeadDuck refuses a result with the wrong shape. It drops any claim whose evidence lies outside the file, and says so.

## Rules every plugin must keep

- Answer for damaged, empty and wrong files too. Do not crash.
- Say in `incomplete` when something could not be seen. Never leave a gap unmentioned.
- Give the same answer for the same file every time.

A damaged file can make another program use far more memory than usual. Start such programs with `json_from` from `deadduck_plugin`: it stops them before they reach the worker's limits, so the plugin can still answer.

`deadduck.plugin_kit.check_plugin` tests the three rules. Every built-in plugin must pass it.
