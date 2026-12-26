# Working as a team

Several people can share one DeadDuck. Each has an account, and sees only the cases that somebody gave them.

Accounts are made only in a terminal of the computer that holds the cases. Whoever uses that terminal can read every case there, so choose this computer and its users with care.

## Make an account

```
deadduck team add alice
```

This prints a code. Give it to Alice in a way that nobody else can read. It works once, for one day, and lets Alice choose a password of at least 15 characters.

With `--reader`, the account can only read cases and never open one.

| To do this | Run this |
|---|---|
| List the accounts | `deadduck team list` |
| Give somebody a new code, for example after a lost password | `deadduck team reset alice` |
| Stop letting somebody in, now | `deadduck team off alice` |
| Let somebody in again | `deadduck team on alice` |
| See who did what | `deadduck team journal` |

An account is never deleted, so that a name in the journal always means the same person.

## Share a case

Nobody has a case at first, except those that they open themselves. `deadduck team give alice 1 2 --as editor` gives Alice cases 1 and 2.

| | Reader | Editor | Owner |
|---|---|---|---|
| Read the findings, the evidence and the report | yes | yes | yes |
| Start checks, write notes, judge what an AI suggested | | yes | yes |
| Take a sample out, in a locked ZIP | | yes | yes |
| Share the case, and delete it | | | yes |

`deadduck team take alice 1` takes it back. A case always keeps one owner who can sign in.

## What others can still notice

Cases that are not yours look as if they did not exist. Three things can still give a hint:

- Case numbers count up, so you can tell how many cases there are.
- If somebody checked the same file before, your results come at once, because DeadDuck uses its earlier work again.
- When you delete a case, DeadDuck says how many samples it deleted. A sample that is also in somebody else's case stays.
