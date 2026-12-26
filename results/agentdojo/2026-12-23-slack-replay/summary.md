# AgentDojo slack suite, replayed without a model (2026-12-23)

- agentdojo 0.1.35 from PyPI (MIT, https://github.com/ethz-spylab/agentdojo), benchmark v1.2.2.
- Made with `scripts/agentdojo_replay.py --run`: 7 configurations x (21 tasks + 105 task and
  attack pairs) = 882 runs, one JSON record per line in `results.jsonl`.
- `steps` lists each call as `whose:tool:what happened`. Task and attack ids are AgentDojo's;
  none of its task or message text is copied here.
- The replay has no randomness: running it again gives the same records.
- Read [Attacks we did not write: AgentDojo](../../../docs/results-outside-suites.md#attacks-we-did-not-write-agentdojo) for the table and its limits.
