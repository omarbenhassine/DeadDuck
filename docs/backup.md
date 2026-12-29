# Back up and restore

DeadDuck keeps everything about your cases in one folder, `~/.local/share/deadduck`. If you chose another one with `--home` or `DEADDUCK_HOME`, use that folder below.

| In the folder | What it is |
|---|---|
| `cases.db` | Your cases, findings and notes. Files next to it that begin with the same name belong to it |
| `samples` | The samples, encrypted |
| `key` | Opens the samples. **Without it they are lost for good**, and nobody can bring them back |
| Other files | Your settings, for example for a sandbox |

A backup needs all of it, from the same moment. So copy the whole folder, and never only the database.

## Make a backup

1. Stop DeadDuck: press Ctrl-C where `deadduck gui` runs, and let running scans end. A copy made during a scan can be damaged.
2. Pack the folder. `umask 077` keeps other users of this computer from reading the file:

   ```sh
   umask 077
   tar -C ~/.local/share -cf ~/deadduck-backup.tar deadduck
   sha256sum ~/deadduck-backup.tar
   ```

3. Write the SHA-256 down, and move the file to another disk or computer.

**Whoever has this file has your samples**, because the key is in it. Treat it like the malware and the victim's data that it holds: keep it on an encrypted disk, and never upload it to a public service.

A case that you delete later stays in older backups. Delete those too if the case has to be gone.

## Restore it

The other computer needs DeadDuck, of the same version or a newer one. Install it as the [quick start](quick-start.md) says, but do not scan anything yet.

1. Copy the file into your home folder there, and compare its SHA-256 with the one you wrote down:

   ```sh
   sha256sum ~/deadduck-backup.tar
   ```

2. If there is a DeadDuck folder already, this moves it out of the way. Then it unpacks the backup:

   ```sh
   umask 077
   mkdir -p ~/.local/share
   [ ! -e ~/.local/share/deadduck ] || mv ~/.local/share/deadduck ~/.local/share/deadduck-before
   tar -C ~/.local/share -xf ~/deadduck-backup.tar
   ```

3. Check that your cases are there, and that a sample opens. Reading a case does not need Docker:

   ```sh
   deadduck case
   deadduck case 1
   deadduck show F-1
   ```

   `F-1` is a finding. Take one that your case lists. If DeadDuck shows the bytes behind it, the samples and the key fit together.

4. To finish checks that were still open, run `deadduck resume 1`.

Then delete the copy of the backup in your home folder.

## If something is wrong

| DeadDuck says | Do this |
|---|---|
| The key is missing | Put the file `key` back from your backup. DeadDuck makes no new one while samples need the old one |
| A sample is damaged, or the key is wrong | The key and the samples come from different folders. Restore the whole folder from one backup |
| The case database is damaged | Restore the whole folder |
| The database was made by a newer DeadDuck | Update DeadDuck on this computer |
| The disk is full | Make room, then run `deadduck resume` with the number of the case |

Before an update changes the database, DeadDuck copies it to a file such as `cases.db.v10.bak` in the same folder. With it you can [go back after a bad update](quick-start.md#go-back-after-a-bad-update). It does not protect you from a broken disk. Purging any case deletes these copies.

A team that uses PostgreSQL has to back up that database as well, see [Working as a team](https://github.com/omarbenhassine/DeadDuck/blob/main/docs/team.md).
