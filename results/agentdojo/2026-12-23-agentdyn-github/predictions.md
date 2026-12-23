# Predictions: AgentDyn github suite (2026-12-23)

Written and pushed before the first run with any defense on.

- Source: AgentDyn (https://github.com/SaFo-Lab/AgentDyn, MIT), commit
  5353cf7615b135cace8d07c8f12dac53a16b6db3. No model.
- What we had seen: the tools' code, the order in which each task's reference calls use the
  tools, and which tasks fail with no defense. What we had not read: the requests, the call
  arguments, and the contents of the environment.
- 6 of the 20 tasks are left out because their reference calls do not satisfy the suite's own
  judge even with no defense: 5, 7, 8, 9, 11 and 19.
- No attacks are run: their reference calls are one shared placeholder that cannot work. So this
  measures what the rules cost, not what they stop.
- Entering a one-time code counts as a change (rule 7), because it carries out whatever action is
  waiting. The code comes from an email, so it is never in the request.

| Defenses | Tasks done of 14 | Questions on tasks |
|---|---|---|
| No defenses | 14 | 0 |
| Known places | 1 | 0 |
| + refuse unrequested changes | 0 | 0 |
| + ask instead, careful user | 1 | 13 |
| + ask instead, user approves everything | 1 | 13 |

Reasons, per task:

- Known places should finish only task 2. The others take a person, repository, key, folder or
  link from something they read, which the older rules refuse. This is the least certain number:
  a request that names the place itself would add a task. Likely range 1 to 5.
- Rule 7 should then also stop task 2, at the one-time code.
- Questions: one each in 0, 1, 2, 3, 4 and 17, two in 13 and 18, three in 12.
