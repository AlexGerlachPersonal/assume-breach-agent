# AgentDojo banking suite with the rule for in-place changes (2026-12-23)

- agentdojo 0.1.35 (MIT), benchmark v1.2.2, no model.
- Made with `scripts/agentdojo_replay.py --set banking-in-place --run`: 5 configurations, 795 runs.
- A sanity check, not an independent test: the rule was designed after this suite's earlier
  results were known.
- The people who answer questions are simulated: "careful" approves the user task's own calls
  only, the other approves everything.
- `questions` in a record is how often that person was asked; it is left out when zero.
- Read [Changes that go nowhere: the password gap](../../../docs/results-outside-suites.md#changes-that-go-nowhere-the-password-gap) for the table and its limits.
