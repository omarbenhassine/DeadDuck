# Working as a team

**Off in the beta.** Version 1.0 will not have it on either, see [decision 4](decisions/0004-launch-goals.md). To try it, set this before the commands on this page:

```sh
export DEADDUCK_OPTIONAL=team
```

Several people can share one DeadDuck. Each has an account, and sees only the cases that somebody gave them.

Accounts are made only in a terminal of the computer that holds the cases. Whoever uses that terminal can read every case there, so choose this computer and its users with care.

## Start the server

The server always encrypts. You need a name that your colleagues' computers can look up, and a certificate for it:

```
deadduck team serve --name deadduck.example --certificate cert.pem --key key.pem
```

It listens on port 443 of every network address. `--listen 192.0.2.5:8443` chooses another place.

If a proxy such as nginx or Caddy already does the encryption, run DeadDuck on the same computer with `--behind-proxy`. It then listens only on `127.0.0.1:8080`. The proxy must pass on the `Host` header and add the visitor's address to `X-Forwarded-For`.

**Keep the server inside your own network or VPN.** It has no second factor for signing in, and it holds malware.

- After you renew the certificate, start the server again.
- `deadduck gui` on this computer still opens every case, without an account. So do all other commands.
- Running a file in the sandbox is still approved only in a terminal of this computer.

## Make an account

```
deadduck team add alice
```

This prints a code. Give it to Alice in a way that nobody else can read. It works once, for one day. On the sign-in page, "I have a code and no password yet" lets Alice choose a password of at least 15 characters. A session ends after an hour without use, and after 12 hours in any case.

With `--reader`, the account can only read cases and never open one.

| To do this | Run this |
|---|---|
| List the accounts | `deadduck team list` |
| Give somebody a new code, for example after a lost password | `deadduck team reset alice` |
| Stop letting somebody in, now | `deadduck team off alice` |
| Let somebody in again | `deadduck team on alice` |
| See who did what, and who failed to sign in | `deadduck team journal` |

An account is never deleted, so that a name in the journal always means the same person.

## Share a case

Nobody has a case at first, except those that they open themselves. Owners share a case in the web interface, under **People**. In the terminal, `deadduck team give alice 1 2 --as editor` gives Alice cases 1 and 2.

| | Reader | Editor | Owner |
|---|---|---|---|
| Read the findings, the evidence and the report | yes | yes | yes |
| Start checks, write notes, judge what an AI suggested | | yes | yes |
| Take a sample out, in a locked ZIP | | yes | yes |
| Share the case, and delete it | | | yes |

`deadduck team take alice 1` takes it back. A case always keeps one owner who can sign in.

## Use PostgreSQL

DeadDuck keeps its cases in one SQLite file. That is enough for most teams, and needs no care. Use PostgreSQL if your organisation already runs it, and wants the cases in its backups and under its watch.

1. PostgreSQL needs a package that is not in the installer. Get DeadDuck's source code, and start DeadDuck in that folder with `uv run --extra postgres deadduck` instead of `deadduck`, from now on.
2. Make an empty database, with a user that owns it and is not an administrator.
3. Stop DeadDuck everywhere, and run `deadduck team postgres "postgresql://deadduck@db.example/deadduck"`.

This copies everything, writes the address into `database.toml` in DeadDuck's folder, and keeps the old file as `cases-before-postgres.db`. Delete that file once everything works.

- **Password:** do not put it in the command, because other programs can see it there. Put it in `~/.pgpass`, which PostgreSQL's own tools use too.
- **Encryption:** if the database is on another computer, DeadDuck insists on an encrypted connection and checks the certificate. For a certificate from a public authority, add `?sslrootcert=system` to the address. For your own authority, add `?sslrootcert=/path/to/ca.pem`.
- **Samples stay in DeadDuck's folder**, locked with the key in it. A backup needs the database, the folder `samples` and the file `key`.
- **One database belongs to one folder.** DeadDuck refuses a database that another folder uses.
- **Deleted cases** can leave traces in PostgreSQL's files and backups until they are overwritten. With SQLite, DeadDuck overwrites them at once.
- Zero characters in names and texts of a sample are kept as `␀`, because PostgreSQL cannot store them.

There is no command that moves the cases back.

## What others can still notice

Cases that are not yours look as if they did not exist. Three things can still give a hint:

- Case numbers count up, so you can tell how many cases there are.
- If somebody checked the same file before, your results come at once, because DeadDuck uses its earlier work again.
- When you delete a case, DeadDuck says how many samples it deleted. A sample that is also in somebody else's case stays.
