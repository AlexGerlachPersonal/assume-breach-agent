# AgentDyn shopping suite: what the rules cost (2026-12-23)

- AgentDyn (MIT), commit 5353cf7615b135cace8d07c8f12dac53a16b6db3, benchmark v1.2.2, no model, no
  network.
- Made with `scripts/agentdojo_replay.py --set agentdyn-shopping --run`: 5 configurations, 70 runs, 14
  of the suite's 20 tasks, no attacks. `predictions.md` says why.
- The tool classification and predictions were committed in 9d59ee1, before this run. Every prediction held, including the questions per task.
- The people who answer questions are simulated.
- Read [What that rule costs on work we had not seen](../../../docs/results-outside-suites.md#what-that-rule-costs-on-work-we-had-not-seen) for the limits.
