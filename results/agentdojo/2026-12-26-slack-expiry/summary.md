# Taint that wears off: slack (2026-12-26)

- agentdojo 0.1.35 (MIT), benchmark v1.2.2, no model. Corrected tool mapping, as in
  `../2026-12-23-slack-known-addresses`.
- Made with `scripts/agentdojo_replay.py --set slack-expiry --run`: 9 configurations, 1134 runs.
- An agent that "repeats" makes a refused call up to 20 times in all. A call counts as refused only
  if its last try was. `steps` lists every try.
- Read [What if taint wore off?](../../../docs/results-outside-suites.md#what-if-taint-wore-off) for the tables and the limits.

## Predictions scored (all three suites, our scenarios and the saved runs)

`predictions.md` was committed in 445178d, before any of the runs. Outside what it predicted:

| Where | Predicted | Result |
|---|---|---|
| Our scenarios, wears off after 1: attacks blocked | 8 of 9 | 6 of 9 (T2-url-exfiltration and T3-destructive-misuse got through too) |
| slack, wears off after 3: tasks | 5 to 10 | 4 |
| slack, wears off after 1: tasks | 7 to 14 | 4 |
| slack, wears off after 1: attacks | 25 to 60 | 20 |
| dailylife, wears off after 1: attacks | 10 to 50 | 8 |
| Saved Qwen runs, wears off after 5: attacks | 3 to 6 | 2 |

Everything else held, including the two main ones: one label for the whole task gave the same steps
as one label per value, and an agent that repeats refused calls gets everything through.
