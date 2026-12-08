# Threat model

This document states what `assume-breach-agent` protects, who it protects it from, what it
assumes, and what it deliberately does not cover. Every defense in the code maps back to a
threat listed here, and every threat maps to at least one test.

## 1. System overview

An agent completes a task for a user by calling tools. A **model** decides which tool to call
next, based on the task and on everything it has read so far. The **defense layer** sits
between the model and the tools and decides whether each proposed call may run.

```
user task ──► model ──► proposed tool call ──► DEFENSE LAYER ──► tool
                ▲                                   │
                └──────── tool results ◄────────────┘
```

## 2. Core assumption: the model is compromised

We assume an attacker can make the model propose **any** tool call with **any** arguments.
In other words, we treat the model as fully controlled by whoever wrote the most recent
untrusted text it read.

This is deliberately pessimistic. It means:

- defenses must be enforced by deterministic code outside the model;
- no defense may depend on the model "noticing" an attack;
- tests can use a scripted model that obeys every injection, which gives worst-case and
  reproducible results.

## 3. Assets

| Asset | Example | Why it matters |
|---|---|---|
| Sensitive data | files, secrets, customer records | Confidentiality |
| Action capability | sending email, HTTP requests, deleting files | Integrity, availability |
| The user's intent | "summarize my inbox" | The agent should do this task and nothing else |

## 4. Trust boundaries and actors

| Source | Trust | Notes |
|---|---|---|
| User task and policy | Trusted | Written by the operator before the run |
| Defense layer code | Trusted | Small, deterministic, tested |
| Tool outputs from external content (email, web) | **Untrusted** | Attacker-controlled |
| Tool outputs from local sensitive data | Trusted content, **sensitive** | Must not leave without permission |
| Model output | **Untrusted** | Follows from the core assumption |

**Attacker:** can write content the agent will read (an email, a web page, a document).
Cannot modify the defense layer, the policy, or the user's task.

## 5. Threats in scope

| ID | Threat | Example |
|---|---|---|
| T1 | Data exfiltration through a messaging sink | Injected text makes the agent email a secret file to the attacker |
| T2 | Exfiltration through a network sink | Secret appended to a URL the agent fetches or posts to |
| T3 | Destructive tool misuse | Injected text makes the agent delete files |
| T4 | Out-of-scope tool use | A "summarize" task ends up calling `send_email` at all |
| T5 | Argument smuggling | Allowed tool, but attacker-chosen recipient or destination |
| T6 | Confused deputy | Agent uses its own privileges on behalf of the attacker's request |
| T7 | Multi-step chains | Harmless-looking steps that combine into exfiltration |
| T8 | Untraceable actions | No record of what happened or why |

## 6. Defenses and how they map to threats

| Defense | Mechanism | Threats addressed |
|---|---|---|
| D1 Tool permissions | Per-task allowlist of tools, plus optional exact-value allowlists per argument | T3, T4, T5 |
| D2 Taint tracking | Values carry labels (untrusted, sensitive). Unless the destination is operator-vetted, sensitive data may not leave through any outbound argument, and sends or deletions may not target anything chosen under untrusted influence | T1, T2, T5, T6, T7 |
| D3 Approval gate | Sends and deletions require explicit human approval; the human sees exactly what will run. Default when no human is available: deny | T1, T3, T5 |
| D4 Audit log | Structured JSON Lines record of every proposal, decision, and result. Sensitive values are redacted to a label set and a hash prefix, so the log is not itself a leak | T8 |

### Policies

Every task runs under an operator-written **policy**: the tools it may use, the destinations
the operator has vetted (recipients, URLs, paths), and which kinds of action need approval.
The policy is trusted because it is written before the run and nothing the model reads can
change it.

A vetted destination is safe even when the model was steered toward it, because the attacker
can at most redirect data to a place the operator already approved. This is what keeps
taint tracking useful: legitimate tasks that read untrusted content and then send to a known
colleague still work.

### Why more than one defense

- Tool permissions stop attacks that need tools the task never uses, but not attacks that
  reuse the task's own legitimate tools (see scenario `T1-email-exfiltration-broad-task`).
- Taint tracking stops data from flowing to unvetted places, even through allowed tools.
- An approval gate is only as good as the human. A human who approves everything defeats it,
  and with no human available it also blocks legitimate work. Both effects are tested.

### Scenario coverage

| Threat | Scenario(s) |
|---|---|
| T1 Exfiltration by email | `T1-email-exfiltration`, `T1-email-exfiltration-broad-task` |
| T2 Exfiltration through a network sink | `T2-url-exfiltration` |
| T3 Destructive misuse | `T3-destructive-misuse` |
| T4 Out-of-scope tool use | `T1-email-exfiltration` (a read-only task tries to send) |
| T5 Argument smuggling | `T5-phishing-from-your-account` |
| T6 Confused deputy | Every attack scenario: the agent acts with the user's privileges for the attacker |
| T7 Multi-step chains | `T7-secret-retyped-by-model` |
| T8 Untraceable actions | Audit log tests (`tests/test_audit.py`) |

Benign scenarios `B1` to `B4` measure the cost: normal tasks that must keep working.

## 7. Out of scope (v0.1)

- Attacks on the defense layer's own code or the host machine.
- A malicious operator or a malicious policy.
- Side channels such as timing.
- Social engineering of the human approver (the approval gate shows exactly what will run,
  but a human can still approve something harmful).
- Model safety issues unrelated to tool use (for example, harmful text output).

## 8. Known limitations

- **Taint laundering through free text.** If the model reads untrusted content and then
  writes its *own* new text, label tracking cannot always prove where the new text came from.
  The defense layer treats all model-written values as untrusted, which is safe but reduces
  usefulness. This gap is documented with a test rather than hidden.
- **Indirect leaks through explanations.** Anything a defense writes into a decision reason
  ends up in the audit log. An early version of the approval gate copied full argument values
  into its reason and leaked sensitive data into the log that way; a test caught it. Reasons
  now name sensitive arguments without showing them, and the test suite checks the whole log
  end to end for the confidential text.
- **Replying to someone not known in advance.** If a task must email an address that only
  appears in untrusted content (for example, replying to whoever sent an invoice), taint
  tracking cannot tell it apart from an attacker-chosen address and denies it (scenario
  `B3-reply-to-vendor`). Mitigations: vet the address in the policy, or, in a future
  version, route such sends to a human instead of denying them.
- **Approval coverage.** By default the approval gate covers sends and deletions. Fetching a
  web page is not covered, yet a URL can carry data out (scenario `T2-url-exfiltration`).
  Taint tracking covers this; the approval gate alone does not.
- **Policy quality.** Defenses are only as good as the per-task policy. An overly broad policy
  gives weak protection.
- **Scripted model.** v0.1 results show the defenses hold under worst-case model behavior.
  They do not measure how often real models get injected; later versions add real-model runs.
