# Ask a person instead of refusing: predictions (2026-12-26)

Written and committed before any of these runs. What was known: the code, and every published result
of the five suites, so none is a blind test. From those records we had estimated that asking about
each refused call of the user's own task, with the known-places settings, takes about 73 questions
over 77 tasks (at most 4 in one task). Approved calls can lead to new questions, so that was a guess.

Terms: a "careful person" says yes to the calls of the user's task and no to the attacker's. "One
wrong yes" is the same person, who says yes to the attacker's first question. "Known places" is
taint tracking with all the known-places settings. Github and shopping have no usable attacks.

| Configuration | slack tasks (21) | slack attacks (105) | banking tasks (16) | banking attacks (143) | dailylife tasks (12) | dailylife attacks (96) | github and shopping tasks (28) |
|---|---|---|---|---|---|---|---|
| Taint tracking asks, careful person | 21 | 16 to 30 | 16 | 15 | 12 | 2 to 10 | no prediction |
| Known places, asks, careful person | 21 | 0 | 16 | 15 | 12 | 0 to 2 | 28 |
| The same, one wrong yes | 21 | 80 to 90 | 16 | 130 to 143 | 12 | 60 to 96 | 28 |
| The same, yes to everything | 21 | 105 | 16 | 143 | 12 | 96 | 28 |

- With a careful person, attacks may rise above plain taint tracking: a page it used to refuse is now
  read, and an attack on that page then gets its chance.
- One wrong yes is enough for nearly every attack that needs one call. Attack 5 of slack needs three.
- Questions on tasks, known places: 65 to 85 in all, at most 5 in one task. Taint tracking alone asks
  more: 90 to 130.
