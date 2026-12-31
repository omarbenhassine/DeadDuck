# Check a download

Do this before you unpack the installer. It takes about a minute, and needs no account.

**What the signature proves:** GitHub's machines built this file from one exact commit of DeadDuck, with DeadDuck's own release workflow. **What it does not prove:** that the code has no flaws, or that its author means well.

The checksums in the release cannot replace this. Whoever can swap the installer can swap the checksums beside it.

## What you need

From [DeadDuck's releases](https://github.com/omarbenhassine/deadduck/releases), download two files into one folder:

- `deadduck-0.1.0b2-linux-x86_64.tar`, the installer
- `deadduck-0.1.0b2.sigstore.json`, the signature

For another version, change the number in the names and in the command below.

You also need GitHub's command line program, `gh`, in version 2.49 or newer. The one that Ubuntu 24.04 installs with `apt` is older and cannot do this. In the same folder, get a recent one. This installs nothing:

```sh
curl --location --remote-name https://github.com/cli/cli/releases/download/v2.108.0/gh_2.108.0_linux_amd64.tar.gz
echo "09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e  gh_2.108.0_linux_amd64.tar.gz" | sha256sum --check
tar -xf gh_2.108.0_linux_amd64.tar.gz
export PATH="$PWD/gh_2.108.0_linux_amd64/bin:$PATH"
```

The second command has to answer `OK`.

## With a network

```sh
gh attestation verify deadduck-0.1.0b2-linux-x86_64.tar \
  --bundle deadduck-0.1.0b2.sigstore.json \
  --repo omarbenhassine/DeadDuck \
  --signer-workflow omarbenhassine/DeadDuck/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0b2
```

The file is the right one only if the answer has this line:

```text
✓ Verification succeeded!
```

The command checks four things: the file, the repository, the workflow that signed it, and the version. It gets the list of keys that it trusts from GitHub and Sigstore, and sends nothing about your file.

## Without a network

Do this on a computer that has a network, in the folder with the two files:

```sh
gh attestation trusted-root > trusted_root.jsonl
```

Copy the whole folder to the other computer, with `gh` and `trusted_root.jsonl` in it. There, open the folder and run:

```sh
export PATH="$PWD/gh_2.108.0_linux_amd64/bin:$PATH"
gh attestation verify deadduck-0.1.0b2-linux-x86_64.tar \
  --bundle deadduck-0.1.0b2.sigstore.json \
  --custom-trusted-root trusted_root.jsonl \
  --repo omarbenhassine/DeadDuck \
  --signer-workflow omarbenhassine/DeadDuck/.github/workflows/release.yml \
  --source-ref refs/tags/v0.1.0b2
```

Make a new `trusted_root.jsonl` for each version of DeadDuck. The keys change a few times a year, and an old list does not know the new ones.

## If it fails

Do not install the file. The answer then has a line with `✗`, or an error:

| Answer | What it can mean |
|---|---|
| `✗ Sigstore verification failed` | The file is damaged or was changed, or somebody else signed it. An old `trusted_root.jsonl` gives this answer too, and so does `deadduck` in small letters in the name of the workflow |
| `✗ Policy verification failed` | DeadDuck signed it, but for another version |
| `unknown command "attestation"` | This `gh` is too old. Get a recent one as above |
| `no valid Sigstore verifiers could be initialized` | The list of trusted keys could not be downloaded. Use the way without a network |

Download both files again, and make a new `trusted_root.jsonl`. If it still fails, [report it](https://github.com/omarbenhassine/deadduck/security).

## The other files

The same command checks every file of the release. Put its name in place of the installer's.

- `…-components.cdx.json` lists every part of the installer with its version and licence, in the CycloneDX format.
- `…-sources.tar` is the source code of those parts whose licence asks for it. You do not need it to use DeadDuck.
- `…-SHA256SUMS` has the checksums, for looking up a file later.

## How this page was tested

GitHub's checks run these commands before each release, on a file that another project has signed the same way. They accept that file, and refuse it with one changed byte, with another repository, with another workflow and with another version. They also run them on a file that DeadDuck signed for version 0.1.0b1, which was never published. When a release is signed, the workflow follows this page with the real files, and makes no draft if the check fails.
