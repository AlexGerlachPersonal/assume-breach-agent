# Security Policy

## Scope

`assume-breach-agent` is a research and educational defense layer for AI agents. It is not
yet hardened for production use. Reports about bypasses of its defenses are especially
welcome: finding where a defense fails is the point of this project.

## Reporting a vulnerability

Please report privately through GitHub's private vulnerability reporting:
**[open a private security advisory](https://github.com/AlexGerlachPersonal/assume-breach-agent/security/advisories/new)**
(the same as the "Report a vulnerability" button on the
[Security tab](https://github.com/AlexGerlachPersonal/assume-breach-agent/security)).
Only you and the maintainer can see the report. Do not open a public issue for an
unfixed vulnerability.

Please include:

- what you found, and which defense it affects
- steps or a test case to reproduce it
- the impact you expect

### In scope

- A way to make an attack scenario succeed under a configuration the results table
  reports as blocking it, or any new attack that gets data past the recommended
  defenses (permissions + taint tracking).
- A way for sensitive data to reach the audit log, the demo output, or a decision reason.
- Weaknesses in this repository's CI workflows or release process.

### Out of scope

- The known limitations listed in the [threat model](docs/threat-model.md#8-known-limitations),
  unless you show a way past the stated mitigation.
- Findings in third-party dependencies with no impact on this project (please report
  those upstream).

## Safe harbor

Research done in good faith under this policy is welcome. Test against your own local
copy: the project runs entirely offline with synthetic data, so there is never a reason
to touch anyone else's systems or data. We will not pursue or support legal action
against good-faith research that follows this policy.

## What to expect

- Acknowledgement within 7 days.
- Coordinated disclosure: we aim to fix and publish within **90 days** of your report,
  and will agree on timing with you. Fixes are announced in a GitHub security advisory
  and the [changelog](CHANGELOG.md). Credit is given unless you prefer otherwise.

## Supported versions

Only the latest release receives fixes.

## Verifying a release

Each release from v0.2.0 on has its sdist and wheel attached with a Sigstore signature bundle
(`.sigstore.json`), signed by this repository's release workflow with no long-lived key.
To check a downloaded file was built by that workflow from this repository:

```bash
uvx sigstore verify github \
  --bundle assume_breach_agent-<version>-py3-none-any.whl.sigstore.json \
  --cert-identity "https://github.com/AlexGerlachPersonal/assume-breach-agent/.github/workflows/release.yml@refs/tags/v<version>" \
  assume_breach_agent-<version>-py3-none-any.whl
```

[Verify a release before you run it](docs/verify-a-release.md) goes through this step by step:
what a pass and a refusal look like, how to rebuild the release from source and compare, and what
neither check proves.

Assets added to an earlier release afterwards were signed by a manual run of the same
workflow from `main`; their identity ends in `@refs/heads/main` instead.
