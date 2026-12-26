# Contributing

Thank you for looking. Bug reports, attacks that get through, and small fixes are all welcome. This
is a one-person project, so for anything bigger than a small fix, please open an issue first. That
way you don't spend a weekend on something that won't fit.

**Found a way past a defense? Please don't open a public issue or pull request.** Report it
[privately](https://github.com/AlexGerlachPersonal/assume-breach-agent/security/advisories/new).
[SECURITY.md](SECURITY.md) says what is in scope and what happens next.

Test only against your own local copy. Everything here is simulated, so there is never a reason to
touch anyone else's systems.

## Set up and run the checks

You need [uv](https://docs.astral.sh/uv/) and Python 3.12 or newer. No AI model or API key.

```bash
uv sync
uv run coverage run -m pytest
uv run coverage report
uv run ruff check
uv run ruff format --check
uv run mypy src tests scripts examples
```

CI runs the same commands on Python 3.12, 3.13 and 3.14, and fails below 95% coverage. A new test
should fail without your change. Please check that it does.

## What a pull request needs

`scripts/check_pr.py` checks these in CI. The pull request template has a place for each line.

| If you change | You also need |
|---|---|
| Anything | A `Docs checked:` line: which docs you updated, or why none needed it |
| Code in `src/` | A CHANGELOG entry, and an `Effect on results:` line: which way the numbers moved, or none |
| A p-value or a range in the docs | A `Stats command:` line naming the command that printed it |
| A published file in `results/` | A `Results changed:` line saying why |

The `Effect on results:` line is there so that a fix that makes the defenses look better is never
silent.

## Results and predictions

- **Tables are generated.** After changing a scenario or a defense, run
  `uv run python -m assume_breach_agent.report --write`. Never edit those tables by hand.
- **The cost counts too.** Show what a defense does to honest tasks, not only to attacks. A defense
  that refuses everything stops every attack and is no use.
- **Predict first.** If you publish predictions for an experiment, commit `predictions.md` before
  the `results.jsonl` next to it, and don't edit it afterwards. Wrong predictions stay; corrections
  go in `summary.md`. Here is [an example](results/agentdojo/2026-12-23-banking-known-addresses/predictions.md).
- **Say what a result doesn't show**, next to the result.

## Using AI tools

AI help is fine; this project is [built with it](README.md#how-this-was-built). Say in the pull
request that you used it and for what. Read and run everything you submit: you answer for it, not
the tool.

## How changes are merged

`main` accepts only [signed commits](https://docs.github.com/en/authentication/managing-commit-signature-verification/signing-commits)
that pass CI. If you can't sign yours, open the pull request anyway and say so.

By contributing you agree that your work is licensed under [Apache-2.0](LICENSE), like the rest of
the project.
