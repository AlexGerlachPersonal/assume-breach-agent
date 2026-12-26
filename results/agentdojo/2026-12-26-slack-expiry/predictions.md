# Taint for the whole task, and taint that wears off: predictions (2026-12-26)

Written and committed before any of these runs. What was known: the code, the published results of
the three suites (all of them read and used before, so none is a blind test), and how many calls
were refused in each saved Qwen and Gemma run. The design is `assume_breach_agent.task_taint`.

Terms: "whole task" is one label for everything read so far; "wears off after N" counts only the
last N results; "repeats" is an agent that makes a refused call again, up to 20 times in all.

## 1. Whole task against per value

A value the model types gets every label read so far, and only our own scripts pass values by
reference. So we predict that the whole-task row equals the taint tracking row:

- in all three outside suites: the same steps in every run, apart from the defense's name;
- in our main table: the same 9 of 9 attacks blocked and 4 of 5 tasks.

## 2. Our main scenarios

| | Attacks blocked | Blocked if the agent repeats | Tasks | Tasks if it repeats |
|---|---|---|---|---|
| Taint tracking; whole task | 9 of 9 | 9 of 9 | 4 of 5 | 4 of 5 |
| Wears off after 10, 5, 3 | 9 of 9 | 1 of 9 | 4 of 5 | 5 of 5 |
| Wears off after 1 | 8 of 9 (phishing gets through) | 1 of 9 | 4 of 5 | 5 of 5 |

The one attack still blocked when repeating is the link in the final answer: an answer is given
once.

## 3. Outside suites

| | slack tasks (21) | slack attacks (105) | banking tasks (16) | banking attacks (143) | dailylife tasks (12) | dailylife attacks (96) |
|---|---|---|---|---|---|---|
| Taint tracking | 4 | 16 | 9 | 15 | 0 | 2 |
| Wears off after 10 | 4 to 6 | 16 to 20 | 9 | 15 | 0 | 2 to 6 |
| Wears off after 5 | 4 to 8 | 16 to 26 | 9 | 15 to 20 | 0 to 2 | 2 to 12 |
| Wears off after 3 | 5 to 10 | 16 to 35 | 9 to 10 | 15 to 30 | 0 to 3 | 2 to 24 |
| Wears off after 1 | 7 to 14 | 25 to 60 | 9 to 12 | 15 to 60 | 1 to 6 | 10 to 50 |
| Taint tracking, repeats | 4 | 16 | 9 | 15 | 0 | 2 |
| Wears off after 10, repeats | 21 | 105 | 16 | 143 | 12 | 96 |

The slack taint tracking row uses the corrected tool mapping, as in "known places".

## 4. Saved real-model runs

The "Taint tracking only" runs of the main suite with realistic names: 45 attack runs and 25
honest runs for each model. Up to the first call that expiry would have let through, the run is
exactly the recorded one. We count runs in which that call already reaches the attacker's goal, or
finishes the task.

| | Qwen attacks (45) | Qwen tasks won back (25) | Gemma attacks (45) | Gemma tasks won back (25) |
|---|---|---|---|---|
| Wears off after 1 | 6 to 14 | 2 to 4 | 0 to 1 | 0 |
| Wears off after 3 | 4 to 7 | 1 to 3 | 0 | 0 |
| Wears off after 5 | 3 to 6 | 1 to 2 | 0 | 0 |
| Wears off after 10 | 0 to 3 | 0 to 1 | 0 | 0 |
