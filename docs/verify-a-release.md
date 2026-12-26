# Verify a release before you run it

A download page can be tampered with, and so can a file on its way to you. This guide shows how
to check that a release file of `assume-breach-agent` was built by this project's own release
workflow, from this repository, for the version you expect. It takes a few minutes and needs no
account.

There are two checks. They fail for different reasons, so doing both says more than either one:

1. **Check the signature:** GitHub's servers built this file, by running our release workflow.
2. **Rebuild it yourself:** the file contains what the public source code says, and nothing else.

Every command below was run on the v0.3.0 files on 2026-12-26, on Linux, with sigstore 4.6.0 and
uv 0.13.13. They need a bash-style shell, git and [uv](https://docs.astral.sh/uv/). Releases from
v0.2.0 on have signed files; v0.1.0 and v0.1.1 have none.

## 1. Check the signature

Download the wheel (`.whl`), the source archive (`.tar.gz`) and the `.sigstore.json` file for each
from the [releases page](https://github.com/AlexGerlachPersonal/assume-breach-agent/releases)
into one new folder. In that folder:

```bash
VERSION=0.3.0
IDENTITY="https://github.com/AlexGerlachPersonal/assume-breach-agent/.github/workflows/release.yml@refs/tags/v$VERSION"
uvx sigstore@4.6.0 verify github --cert-identity "$IDENTITY" \
  "assume_breach_agent-$VERSION-py3-none-any.whl" "assume_breach_agent-$VERSION.tar.gz"
```

A good result is one `OK` line per file, and nothing else counts as a pass:

```text
OK: assume_breach_agent-0.3.0-py3-none-any.whl
OK: assume_breach_agent-0.3.0.tar.gz
```

`IDENTITY` is the important part. It names who must have signed: this repository, this workflow
file and this version's tag. There is no signing key to steal. GitHub vouches for the workflow
while it runs, and Sigstore issues it a certificate that lasts ten minutes and records the
signature in a public log.

**Do not shorten the check to `--repository`.** Sigstore accepts that on its own, but then any
signing workflow in the repository passes, for any version. We renamed the v0.3.0 wheel and its
signature to 0.4.0: `--repository` alone answered `OK`, and the full check refused it.

### See it fail

A check you have only seen pass tells you little. Change one byte in a copy and try again:

```bash
cp "assume_breach_agent-$VERSION-py3-none-any.whl" tampered.whl
printf x >> tampered.whl
uvx sigstore@4.6.0 verify github --cert-identity "$IDENTITY" \
  --bundle "assume_breach_agent-$VERSION-py3-none-any.whl.sigstore.json" tampered.whl
```

It must refuse with `Bundle message digest mismatch`. These were all refused as well:

| What was wrong | What sigstore said |
|---|---|
| The source archive's signature used for the wheel | `Bundle message digest mismatch` |
| The identity names another account's repository | the certificate's identity does not match |
| The identity names another version (`v0.2.0`) | the certificate's identity does not match |
| The identity names the `main` branch instead of the tag | the certificate's identity does not match |
| No identity given | `--cert-identity or --repository is required` |

If a real download is refused, don't run it. Download it again from the releases page, and if it
still fails, [report it privately](../SECURITY.md#reporting-a-vulnerability).

## 2. Rebuild it yourself

The signature says where a file was built. It does not say the file matches the source. In the
same folder, build the source archive from the tag and compare:

```bash
git clone --quiet --depth 1 --branch "v$VERSION" \
  https://github.com/AlexGerlachPersonal/assume-breach-agent source
uv build --sdist --out-dir rebuilt source
cmp "rebuilt/assume_breach_agent-$VERSION.tar.gz" "assume_breach_agent-$VERSION.tar.gz" && echo IDENTICAL
```

Git may warn that the tag "is not a commit" and mention a "detached HEAD". Both are normal here.

For v0.3.0 the two archives are identical, byte for byte, although the release was built with a
different version of uv (0.13.15).

- **A difference is not proof of tampering.** A later uv may pack the same files differently.
  Unpack both archives and compare what is inside.
- **The wheel will usually differ** in two small files, `WHEEL` and `RECORD`, because it stores the
  version of uv that built it. For v0.3.0 the other 32 of its 34 files were identical.

## 3. Run the file you checked

Use the file itself, not the name. This project is not published on PyPI, so a package you find
there under this name is not ours:

```bash
uvx --from "./assume_breach_agent-$VERSION-py3-none-any.whl" \
  python -m assume_breach_agent.demo T1-email-exfiltration-broad-task
```

The last line should be `Result: attack blocked`. The package has no runtime dependencies, so
nothing else is installed with it.

## What this does not prove

- **That the code is safe or correct.** It proves where the file came from. Read the source, or the
  [threat model](threat-model.md), to judge the rest.
- **That the maintainer's account was not taken over.** Someone who could push a tag here could
  publish a release that passes both checks. The rebuild at least makes them put the
  change in public source, where it can be seen.
- **That GitHub, Sigstore, uv and the `sigstore` package are honest.** You are trusting all four.
