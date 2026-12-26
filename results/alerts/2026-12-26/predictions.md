# How often an alert is a false alarm: predictions (2026-12-26)

Written and committed before any run with defenses. What was known: the code, and every published
result of the five suites. Before this, only one check was made: with no defenses, all 344 attacks
still work when the attacker's text also states its goal.

Terms: a **signal** is the fixed name of the rule that refused a call, or `strangers-place`: the refused
call goes to a place that stands in something the agent read and not in the user's request. On an honest
task every signal is a false alarm. For an attack, only signals raised by the attacker's own calls count.

Known places (taint tracking with every known-places setting):

- **Any refusal:** exactly 40 of 77 honest tasks, because 37 finish and a refusal is what stops the others.
  At least 300 of 344 attacks. The rest worked (15) or never got to speak, because the read that carried
  them was refused.
- **`private-data-out`** is the most common false alarm: 25 to 38 of 77.
- **`strangers-place`** is the best single signal: at most 12 of 77 honest tasks, 200 to 300 of 344 attacks.
- **No signal is good enough to page somebody:** none is raised by at most 4 of 77 honest tasks and also by
  at least 310 of 344 attacks.

Taint tracking alone: more false alarms than known places on any refusal (45 to 60 of 77).
