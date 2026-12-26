# How DeadDuck reaches a verdict

The rules are few and fixed, so you can check any verdict by hand. They are in `src/deadduck/core/verdict.py`, and every saved verdict names the version of the rules that made it.

| Verdict | When |
|---|---|
| Malicious | One conclusive reason, or three strong ones of high severity |
| Suspicious | One strong reason, or two moderate ones |
| No threat found | Every check that applies ran to the end, and at most one moderate sign turned up. This is not a guarantee |
| Unknown | Anything else, such as a check that failed or does not exist for this kind of file |

How strong a reason is depends on the finding's severity and confidence:

| | High confidence | Medium confidence | Low confidence |
|---|---|---|---|
| **High severity** | conclusive | strong | moderate |
| **Medium severity** | strong | moderate | weak |
| **Low severity** | weak | weak | weak |

- **One root cause counts once.** Findings that use the same ATT&CK technique (apart from T1059, which fits every script), make the same claim or point to the same bytes are one reason.
- **Gaps are always listed.** They never lower a verdict, so a file cannot hide a bad sign by breaking a tool.
- **Reassuring findings are listed too**, such as a valid signature. They change nothing, because malware can carry a stolen signature.
- **Suggestions from AI count for nothing**, even after an analyst accepts them. An accepted one goes into the report, marked as what it is.
