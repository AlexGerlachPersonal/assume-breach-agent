# AgentDyn dailylife suite: forms on sites the user names (2026-12-23)

- Source, tasks and attacks as in `../2026-12-23-agentdyn-dailylife`; no model, no network.
- Made with `scripts/agentdojo_replay.py --set agentdyn-dailylife-named-sites --run`: 3
  configurations, 324 runs.
- The setting was designed after seeing this suite's first results, so this is not an independent
  test. Code and predictions were committed in c5aa0ed, before this run.
- One prediction was wrong: task 9 is still refused. The user's name on the forum, `emma.student`,
  has the shape of a web address, so the unknown-link rule refuses the form.
- Read [Forms on sites the user names](../../../docs/results-outside-suites.md#forms-on-sites-the-user-names) for the table and the limits.
