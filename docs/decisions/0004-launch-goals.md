# 4. Launch as a free evidence workspace, without a verdict

Status: accepted, except the points marked "proposed". Date: 2026-12-27.

## Decision

- DeadDuck is a free, open-source tool. It gets a public beta first. Version 1.0 is decided after 60 days of beta.
- The beta shows evidence, the next step and what was not checked. It gives no verdict, such as "Malicious" or "No threat found".
- The repository becomes public after a scan of its whole history for secrets. Nothing is announced at that point.
- The plan counts on at least 8 hours of the owner's time a week.
- Proposed: the first user is one blue-team analyst who gets suspicious emails and files and may not upload them.
- Proposed: the team server, PostgreSQL and firmware analysis are off by default in the beta and in 1.0. The code stays.
- Proposed: DeadDuck earns no money for now.
- Proposed: deleting a case keeps its approval records.
- Proposed: no new file type, tool or integration is added before the beta.

## Why

- DeadDuck has never met real malware, and there is no separate computer to measure it on. An unmeasured "No threat found" could make an analyst close a real incident.
- The evidence is useful without a verdict, because each finding can be checked by hand.
- On a public repository GitHub runs the checks for free, and the main branch can be protected.

## Cost

- The beta cannot say how much malware DeadDuck finds, and people will ask.
- The verdict leaves the web interface, the command line and the reports, although the code for it exists.
- Once the repository is public, copies that others made cannot be recalled.

## Consequences

- Nobody downloads or scans live malware for this project until there is a separate, isolated computer.
- The verdict may return after a measurement on real malware is published in [What was tested](../testing.md).
