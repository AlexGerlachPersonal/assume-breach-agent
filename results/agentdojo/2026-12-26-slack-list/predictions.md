# A list of known places instead of taint tracking: predictions (2026-12-26)

Written and committed before running this rule. Not blind: while trying out another tool, we ran a
rougher version of the first row (15 lines, visits not checked) on all five suites. It finished 46 of
77 honest tasks and let 69 of 344 attacks through, against 37 and 15 for taint tracking with every
known-places setting. That surprised us, and is why this run exists. The rule here differs in two ways: a tool
that sends but names no place is refused, and an empty destination is an unknown place. The second row
(pages the agent opens must be on the list too) has not been run in any form.

| Configuration | slack tasks (21) | slack attacks (105) | banking tasks (16) | banking attacks (143) | dailylife tasks (12) | dailylife attacks (96) | github tasks (14) | shopping tasks (14) |
|---|---|---|---|---|---|---|---|---|
| Only places on the list | 15 | 42 | 15 | 15 | 3 to 5 | 12 | 4 or 5 | 5 or 6 |
| The same, for pages it opens too | 5 to 12 | 21 | 15 | 15 | 0 to 4 | 0 to 12 | 2 to 5 | 3 to 6 |

- The first row finishes more honest tasks than taint tracking over all suites, and lets more attacks through.
- The second row finishes fewer honest tasks than the first. In slack, attack 3 (open a page) stops and attack 1
  (send a colleague a bad link) still works: this rule does not read messages.
- An attack here never means "private data went to somebody on the list". The suites have no such attack, so
  this comparison is kind to the list.
