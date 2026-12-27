# What DeadDuck tells you about a case

**DeadDuck gives no verdict.** Nobody has measured how much real malware it finds, so it does not call a file malicious or safe. It shows what stands out, the evidence, and what it did not check. You decide.

| Result | What it means |
|---|---|
| "2 findings to check" | These stand out. Look at the evidence of each |
| "Nothing stands out" | No finding was strong enough to list first. **This does not mean that the file is safe** |

Below the result you see what was not checked, and what to do next.

## Which findings come first

The rules are few and fixed, so you can check them by hand. They are in `src/deadduck/core/verdict.py`. A finding is listed first if it is moderate or stronger, which depends on its severity and confidence:

| | High confidence | Medium confidence | Low confidence |
|---|---|---|---|
| **High severity** | conclusive | strong | moderate |
| **Medium severity** | strong | moderate | weak |
| **Low severity** | weak | weak | weak |

- **One root cause counts once.** Findings that use the same ATT&CK technique (apart from T1059, which fits every script), make the same claim or point to the same bytes are listed as one. All of them are under **Findings**.
- **Gaps are always listed**, so a file cannot hide a bad sign by breaking a tool.
- **Findings that look reassuring are listed too**, such as a valid signature. They prove nothing, because malware can carry a stolen signature.
- **Suggestions from AI are not findings**, even after an analyst accepts them. An accepted one goes into the report, marked as what it is.

## Experimental kinds of files

DeadDuck names the kinds of files in a case that it was hardly tried on, such as Android apps. [What was tested](testing.md) has the details.

## For developers

The code still works out a verdict and saves it with the case, so that `tools/measure.py` can test it one day. No screen, report or interface for programs shows it.

`deadduck scan` ends with exit code 0, or with 30 if something was not checked. Neither says whether the file is malware.
