# Draft detection rules

DeadDuck can write the first version of a rule for you. It is a draft: a rule goes to other systems only after you have read it. DeadDuck never installs or sends one.

## A YARA rule for a file

```
deadduck draft-yara 3fa85f rule.yar --harmless FOLDER
```

1. An isolated worker picks the most telling texts out of the file.
2. The rule is tried on every file in `FOLDER`, and on the harmless files that DeadDuck brings along, several thousand of them. Texts that any of them has are left out.
3. The finished rule must match your file and none of the harmless ones. Otherwise you get no rule, and the reason why.

**Give a folder of harmless files of the same kind.** The files that DeadDuck brings along are parts of Linux and Python, so they say little about a Windows program. A good choice is a copy of `C:\Windows\System32` and `C:\Program Files` from a clean computer. DeadDuck says how many files of the same kind it tried, and warns you if there were fewer than 100.

Only you can say that a folder is harmless. If your sample is in it, no text is left for a rule.

A rule can still describe the wrong thing. If malware was packed with a common installer, the texts may belong to the installer, and the rule then finds everything made with it. Read the texts, and unpack first if they say nothing about your sample.

## Sigma rules for behaviour

```
deadduck draft-sigma 7 rules.yml --harmless 9
```

This needs a case that holds a record of a run, for example from [your sandbox](sandbox.md). Only events behind a finding are used: command lines, registry values, files written and names looked up. The name of the user is left out of paths.

To try the rules, run some harmless programs in the same sandbox, and name their cases with `--harmless`, which you can repeat. What those programs do too is left out.
