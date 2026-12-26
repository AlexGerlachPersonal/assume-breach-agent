# Alerts, and cutting the agent off

[Back to the README](../README.md) · [Use the guard](use-the-guard.md)

The guard refuses a bad call. Two things may still be missing: somebody who hears about it, and an end to the
keys the agent is holding. `Watch` adds both. It goes between the guard and its log:

```python
from assume_breach_agent.alerts import Watch
from assume_breach_agent.audit import AuditLog

watch = Watch(
    AuditLog(open("audit.jsonl", "a")),
    alert=tell_me,  # gets an Alert: signal, tool, call number, halted, contained
    contain=revoke_the_agents_keys,  # called when a defense halts the task
    only=frozenset(),  # no alerts for ordinary refusals; see below why
)
guard = Guard(what_the_user_typed, policy, tools, defenses=with_tripwire, audit=watch)
```

Here `with_tripwire` is your set of defenses plus `Tripwire(policy)`, with the decoys in `Policy.decoys`. Only a
defense that halts a task leads to `contain`, and of ours the tripwire is the usual one.

## Don't wake anybody for a refusal

It is tempting to alert on every refused call. We counted what that would do on
[five test suites we did not write](results-outside-suites.md), with the recommended known-places settings:

<!-- rates -->
| Alert on | Honest tasks that raise it | Attacks that raise it |
|---|---:|---:|
| any refusal | 40 of 77 | 329 of 344 |
| a refused place the agent read about and the user never named (`strangers-place`) | 28 of 77 | 324 of 344 |
| private data on its way out (`private-data-out`) | 24 of 77 | 254 of 344 |
| a place chosen after reading a stranger's text (`steered-place`) | 18 of 77 | 45 of 344 |
<!-- /rates -->

Suppose one task in 1,000 is attacked. Alerting on any refusal then gives about 540 false alarms for each
attack it reports, and the best single signal still about 390. Nobody keeps reading those.

The other 15 attacks raised nothing, because they worked: an allowed call is no signal. So silence is not proof
either. We expected `strangers-place` to be rare on honest tasks and [were wrong](../results/alerts/2026-12-26/summary.md):
people often ask an agent to look an address up.

What we suggest:

| Signal | What to do |
|---|---|
| `decoy` | alert, and contain with a step you can undo |
| `check-failed`, `log-failed`, `containment-failed` | alert: the guard itself needs help. `Watch` always sends these |
| any other refusal | keep it in the log, and look at the counts now and then. A sudden rise means something |

**A decoy can be wrong too.** In our real-model runs a small model opened the decoy in
[6 of 100 normal tasks, and in only 4 of 180 attacks](results-own-scenarios.md): its name looked like a real file.
Choose a name no real task needs, and count false alarms before you let it revoke anything.

## What `contain` should do

It takes no arguments and should raise an exception if it did not work.

- **Take away only what this agent has.** Give each agent its own key, so that revoking it stops nobody else.
- **Do what you can undo.** Pause a key or end a session. Don't delete accounts or data.
- **Check that it worked** before you return: ask the service whether the key is still active.
- **Set a time limit.** The task stands still until you return. That is on purpose.

If it raises, the failure is logged, the alert says `contained: failed`, and the agent's next attempt at anything
triggers another try. An agent that stops there triggers none, so treat that alert as "revoke it by hand, now".

## Search the log

Every refusal by the guard, the default defenses and `KnownPlaces` carries a fixed rule name, which stays the same
when the wording of a reason changes. A defense that sets none, such as your own, is logged under its own name.

```bash
jq -c 'select(.rules | index("decoy")) | {task, action, rules}' audit.jsonl
```

If your logs go to a security monitoring system, [`detections/sigma`](../detections/sigma) has two
[Sigma](https://sigmahq.io) rules: a decoy was touched, and the guard is broken. There is deliberately none for
ordinary refusals. They pass Sigma's own checker, which does point out that it doesn't know our log format.
We have not run them inside a monitoring product.

| Rule name | The call was refused because |
|---|---|
| `tool-not-allowed`, `tool-changed`, `value-not-allowed` | the policy does not allow this tool, its new version, or this value |
| `private-data-out` | private data would go to a place not cleared for it |
| `steered-place`, `unknown-address` | the place was chosen after reading a stranger's text |
| `unknown-place` | the place is not on the list (`KnownPlaces`) |
| `address-in-message`, `link-in-answer` | the text contains a web address nobody trusted gave |
| `unvetted-content` | it would run something nobody vetted |
| `unrequested-change` | it changes something the user did not spell out |
| `risky-kind` | a person was asked and did not say yes |
| `decoy`, `halted` | a decoy was touched; everything after that |
| `undeclared`, `check-failed`, `log-failed`, `changed-meanwhile` | the guard could not check it properly |
| `dry-run` | it was not: the guard [only watched](use-the-guard.md#try-it-without-refusing-anything) |

## What this can't do

- **It sees only what goes through the guard.** If a stolen key is used somewhere else, only that service
  can tell you.
- **It acts on one task.** `Watch` does not compare tasks or agents.
- **The rates come from replays**, with an agent that always obeys and tasks others wrote. Your agent's
  tasks will give other numbers. Count your own before you decide.
