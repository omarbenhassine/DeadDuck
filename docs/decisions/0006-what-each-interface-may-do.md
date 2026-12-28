# 6. What each interface may do

Status: accepted. Date: 2026-12-28.

DeadDuck has three interfaces: the command line, the web interface, and MCP, through which an AI program uses it. They do not have to offer the same.

## Decision

1. **There is one report.** `deadduck report` and the web interface write the same report for the same case. The analyst's notes are in it, and what the analyst left out is not. The command says what was left out. `deadduck case CASE --json` stays complete.
2. **A sign that shows which cases an AI can read waits until after the beta**, as long as the beta calls the AI functions experimental. If AI is advertised, it comes first.
3. **The `team` command is off in the beta**, like firmware. `DEADDUCK_OPTIONAL=team` turns it on.
4. **The web interface never approves a sandbox run, and never starts sharing a case with an AI.** Both stay in the terminal, and no option there skips the question.
5. **MCP gets no new function until a real AI program was tried with it**, on harmless files.

An AI program never approves a run, shares a case, accepts a suggestion, takes out a sample or its bytes, deletes a case, opens a file, changes limits, leaves out a finding or writes the report.

## Why

- A report that brings back a finding that the analyst removed can reach a customer.
- An ordinary website cannot reach the web interface. A browser extension, another program of the same user, or an AI that controls the browser could. Such an AI could ask for a run through MCP and then approve it by itself.
- Sharing opens a lasting way out of the computer. It is done once for each case, so the walk to the terminal costs little.
- [Decision 4](0004-launch-goals.md) says that the team functions are off, but `deadduck team add` worked without a switch.
- No real AI program was ever used with DeadDuck, so nobody knows yet which functions one needs.

## Cost

- The analyst has to change to the terminal to approve a run or to share a case.
- Until after the beta, nothing shows which cases are shared. `deadduck unshare CASE` works for any case, shared or not.
- A script that reads `deadduck report CASE file.json` gets fewer findings if some were left out. It can read `deadduck case CASE --json`.

## Consequences

- A pull request that adds one of the forbidden functions needs a new decision first, also if it is only for convenience.
- The terminal is no perfect wall. An AI that controls the terminal can answer there too.
