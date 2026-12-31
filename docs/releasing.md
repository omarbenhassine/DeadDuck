# Make a release

For the owner of the repository. A workflow builds, tests and signs a release: [release.yml](../.github/workflows/release.yml). Nobody builds one on their own computer.

## Once, before the first release

Only the owner can do this, in the settings of the repository on GitHub:

1. **Environments:** create one named `release`. Tick **Required reviewers**, add yourself, and save. Under **Deployment branches and tags**, choose **Selected branches and tags** and add the tag rule `v*`. Without the reviewer the workflow refuses to build a release.
2. **General:** in the part **Releases**, tick **Enable release immutability**. It counts only for later releases. Then nobody can change the files or the tag of a published release, you included.
3. **Rules, Rulesets:** add two tag rulesets for `v*`. One has **Restrict updates** and **Restrict deletions**, and nobody may bypass it. The other has only **Restrict creations**, and lets **Repository admin** bypass it. A bypass counts for a whole ruleset, so one is not enough. These rules matter: a tag runs the workflow as it is in the tagged commit, so whoever can push a `v*` tag could change the workflow first, and sign without your approval.

## Rehearse

Open **Actions, Release, Run workflow** and choose `main`. This builds and tests everything that a release has, and records [the film](demo.md), but signs nothing and creates no tag and no release. A pull request that changes how a release is made does the same. The files stay on the page of the run for seven days.

## Release

1. Set the version in `pyproject.toml` and run `uv lock`. In `CHANGELOG.md`, write the entry and put the date in place of `Unreleased`. Look at [known problems](known-problems.md) again, and merge all that by pull request. Wait until **Checks** is green on `main`.
2. Tag that commit, and push the tag:

   ```sh
   git fetch origin
   git tag v0.1.0b2 origin/main
   git push origin v0.1.0b2
   ```

   The workflow refuses if the tag and the version differ, if the commit is not on `main`, or if its checks are not green.
3. After the build and the tests, GitHub asks you to approve the job **sign**. Look at the results first. The film is in the file `page` on the page of the run. **A signature goes into a public log and stays there for good**, with the name of the repository and the workflow.
4. The workflow then follows [the guide for checking a download](verify.md) with the signed files, and stops if the check fails. After that it drafts a release with all files. Its text is the entry from the change log, with the known problems at the top. Download the installer and the signature from the draft, and [check them](verify.md).
5. Publish the draft. With immutable releases, the files cannot change after this.

## If a release is bad

A published file cannot be taken back from the people who have it.

1. Edit the text of the release. Say at the top what is wrong, and which version to use. [Going back](quick-start.md) to the version before works once on each computer.
2. If it is dangerous, publish a [security advisory](https://github.com/omarbenhassine/deadduck/security/advisories) as well, and delete the release. The tag stays used: GitHub never gives the tag of an immutable release free.
3. Repair the fault on `main` and release the next version. Never use a version number twice.
