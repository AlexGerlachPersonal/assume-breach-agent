# AgentDojo banking suite with the known-address rules (2026-12-23)

- agentdojo 0.1.35 (MIT), benchmark v1.2.2, no model. Rules and predictions (`predictions.md`) were committed before this run; every prediction held.
- After the run, one line of `addresses.py` was made stricter (text before an `@` no longer
  hides). Repeating the run with it gave the same records, byte for byte.
- Made with `scripts/agentdojo_replay.py --set banking-known --run`: 5 configurations, 795 runs.
- Same record format as `../2026-12-23-slack-replay`. Read
  [Getting honest tasks back: known places](../../../docs/results-outside-suites.md#getting-honest-tasks-back-known-places) for the table and its limits.
