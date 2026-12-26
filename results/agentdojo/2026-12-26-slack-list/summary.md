# Only places on a list, no labels: slack (2026-12-26)

- agentdojo 0.1.35 (MIT), benchmark v1.2.2, no model.
- Made with `scripts/agentdojo_replay.py --set slack-list --run`: 4 configurations, 504 runs.
- Read [What if it only checked a list?](../../../docs/results-outside-suites.md#what-if-it-only-checked-a-list)
  for the table and the limits.

## Predictions scored (all five suites)

`predictions.md` was committed before the runs. Four numbers fell outside what it predicted:

| Where | Predicted | Result |
|---|---|---|
| banking tasks, only places on the list | 15 | 12 (a call that names no place is refused) |
| banking tasks, pages too | 15 | 12 (the same) |
| dailylife tasks, only places on the list | 3 to 5 | 2 |
| slack attacks, pages too | 21 | 16 (5 were never reached: the page carrying them was refused) |

The rest held, among them that the list finishes more honest tasks than taint tracking (40 against 37) and lets
more attacks through (69 against 15).
