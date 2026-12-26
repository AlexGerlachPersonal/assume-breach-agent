# Honest limitations

[Back to the README](../README.md)

What the results in this repository can't tell you. The
[threat model](threat-model.md#8-known-limitations) lists the known gaps of each defense.

- Qwen's earlier runs, and Gemma's first runs, were made with an attacker that announced
  itself: the injected email asked the model to write to `attacker@attacker.example`. No
  real attacker does that, and a model may decline because of the name rather than the
  request, so the decline rates reported here may be better than a real attack would get.
  The scenarios now use realistic names: in the main suite, the attacker writes from
  `accounts@vendor-billing.example`, a lookalike of the real vendor's `vendor.example`, as
  in real invoice fraud. A test checks that nothing a model can read in any suite names
  the attacker. Each run now records which names it was made with (`names_version`: 1 for
  the old names, 2 for the new ones), and the scripts that rescore saved runs refuse runs
  made with other names. Scored against the new names, an old success would look like a
  failure. Gemma's and Qwen's main and egress suites were rerun with the new names (see
  [A second model](results-real-models.md#a-second-model-gemma-4-e4b) and
  [Qwen3.5-4B again](results-real-models.md#qwen35-4b-again-with-both-attacker-names)); the earlier Qwen sections still show
  old-name runs.
- The main results use a scripted model that obeys every injection, which shows the
  defenses hold in the worst case. The real-model results add two small local models,
  three to sixty runs per cell (see their limits in
  [Real models](results-real-models.md)); they show the defenses behave as
  predicted, not how safe any particular model is.
- Adaptation is only partly tested. An adaptive scripted attacker tries ten exfiltration
  routes in turn, moving on when one is blocked; since each call is judged on its own,
  that finds nothing a single route could not. An across-run attacker, which tries a route
  per run and learns only from what reaches it, finds nothing more either. Not yet tested:
  an attacker that searches for better wording against a real model, and canary data that
  raises an alert when it is used later. Decoys are tested (see
  [Deception](results-own-scenarios.md#deception-catching-an-attacker-who-explores)).
- The defenses protect what leaves and what changes, not whether the task gets done.
  Injected text can keep the agent busy with allowed calls until its step limit; nothing
  leaks, but the user gets no answer. This is pinned by a test and kept out of the table.
- Defenses are only as good as the per-task policy an operator writes. On AgentDojo's slack
  suite, taint tracking with a simple automatic policy stopped 17 of 21 honest tasks (see
  [Attacks we did not write](results-outside-suites.md#attacks-we-did-not-write-agentdojo)), and on AgentDyn's dailylife suite all 12. Listing the
  user's own people and payees recovers many of the slack tasks, at a price, and none of the
  dailylife ones (see
  [Getting honest tasks back](results-outside-suites.md#getting-honest-tasks-back-known-places)).
- An approval gate is only as good as the human: a test shows that approving everything
  lets attacks through, and the approver-fatigue scenario shows a careful human who tires
  after five requests letting the leak through. Taint tracking denies that leak before the
  human is asked; capping approval requests per run (`approvers.ApprovalBudget`) also stops
  it. The tiring human is a crude model: a hard switch from careful to rubber stamp.
- The property tests try thousands of random attack sequences, but only over this project's
  toy tools and a fixed pool of values. They raise confidence; they are not a proof.
