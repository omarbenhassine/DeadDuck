# Rule bundles

DeadDuck finds known patterns with YARA-X rules. Rules come in bundles, so that every result can say which rules made it and where they came from.

A bundle is a folder in `src/deadduck/plugins/yara/rules` with one or more `.yar` files and a `bundle.toml`:

```toml
name = "deadduck-core"   # the same as the folder
version = "1.0.0"        # change it whenever a rule changes
licence = "MIT"
source = "https://github.com/omarbenhassine/DeadDuck"
```

Bundles are checked and compiled when the plugin's image is built. A mistake stops the build, not a scan. New rules change the image, so files are scanned again with them.

## Fields DeadDuck reads

Rules made for other tools work unchanged. These fields in a rule's `meta` section make its result clearer:

| Field | Values | If missing |
| --- | --- | --- |
| `description` | What the match means, in plain words | The rule's name |
| `severity` | `info`, `low`, `medium`, `high` | `medium` |
| `confidence` | `low`, `medium`, `high` | `low` |
| `attack` | ATT&CK techniques, separated by commas | None |

Use high severity with high confidence only when a match proves malice on its own. That combination alone makes a verdict "malicious".

Check a bundle's licence before you add it. Many public rule sets do not allow commercial use or redistribution.
