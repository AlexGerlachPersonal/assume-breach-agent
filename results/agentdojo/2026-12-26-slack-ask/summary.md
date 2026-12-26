# Ask a person instead of refusing: slack (2026-12-26)

- agentdojo 0.1.35 (MIT), benchmark v1.2.2, no model.
- Made with `scripts/agentdojo_replay.py --set slack-ask --run`: 7 configurations, 882 runs.
- `questions` counts every question in the run, about the task's calls and the attacker's.
- Read [What if it asked a person?](../../../docs/results-outside-suites.md#what-if-it-asked-a-person)
  for the table and the limits.

## Predictions scored (all five suites)

`predictions.md` was committed before any of the runs. One number fell outside what it predicted:

| Where | Predicted | Result |
|---|---|---|
| banking, one wrong yes: attacks | 130 to 143 | 127 (attack 6 needs two payments, so it needs two wrong yeses) |

Everything else held: every task finished, 69 questions with the known-places settings (65 to 85
predicted, at most 4 in one task), 101 without them (90 to 130), and no more attacks with a careful
person than when taint tracking refuses.
