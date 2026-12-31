# 7. Signed releases, and one way back

Status: accepted. Date: 2026-12-29.

DeadDuck gets a ready-made installer. Whoever swaps it owns the computers of the analysts, so they must be able to check it. Its first version must already be able to update, go back and leave.

## Decision

1. **GitHub builds, tests and signs a release.** Nobody builds one on their own computer. The job that signs runs nothing from the repository, and gets only the files that were tested. It waits until the owner approves it.
2. **There is no key to steal.** The signature is a build attestation: GitHub vouches for the workflow, the repository, the tag and the commit, and Sigstore keeps a public record. [The guide](../verify.md) checks the file, the workflow, the repository and the tag, also without a network.
3. **A tag starts a release, and the owner publishes it.** The workflow refuses a wrong tag, a commit outside `main`, checks that are not green, and an environment without a reviewer. A rehearsal does everything except signing.
4. **Each installation knows its own tools.** It records the exact ID of each image and gives it names of its own. Names such as `deadduck-yara:1.0.0` do not identify a release, because a newer base image can take them over.
5. **One earlier version stays.** An update keeps the program, the images, the security profile and, if the layout of the database changes, a copy of the database. Going back works once, without a network, and with a new version that does not start.
6. **Deleting a case wins over going back.** It deletes the copies of the database too. So a deleted case never returns, and then there may be no way back.
7. **Removal leaves the cases, unless the person asks.** Then it wants a typed word.
8. **Going back and removing are scripts and not commands.** They have to work when the program is broken.

## Why not

- **A key of our own.** It has to be stored, protected and replaced by one person. If it is lost, so is the trust in every release.
- **Checksums only.** Whoever can swap the installer can swap the checksums beside it.
- **More than one earlier version.** Each takes about 2 GB, and each step back can lose cases.
- **An older program on a newer database.** The older one refuses it, and guessing could destroy cases.

## Cost

- The check needs a recent `gh`, which Ubuntu 24.04 does not have.
- A signature names the repository and the workflow in a public record for good.
- The signature proves where a file was built. It does not prove that the code is harmless. Whoever controls the owner's account can still sign.
- Cases from after an update can be lost by going back. `go-back.sh` lists them and asks.

## How it is tested

`tests/installer` updates, goes back and removes with two real installers, and kills each script at every step. `tests/release` runs the commands of the guide on a file that another project signed, and on one that DeadDuck signed. The release workflow runs them again on each new release, before it makes the draft. `tests/unit/test_check_release.py` holds the refusals. [What was tested](../testing.md) has the results.
