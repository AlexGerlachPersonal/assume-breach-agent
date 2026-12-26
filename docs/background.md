# Background

[Back to the README](../README.md)

The design draws on published research on securing agents by architecture rather than by
filtering, and is not affiliated with any of these projects.

**Why not filter?** Most defenses try to make the model *notice* the trick. Research keeps showing
that a determined attacker gets past those filters: one 2025 study bypassed 12 published defenses,
most with attack success rates above 90%, even though most had originally reported near-zero
([Nasr et al., *The Attacker Moves Second*](https://arxiv.org/abs/2510.09023), USENIX Security 2026).

**The core defense is not new.** Tracking where data came from and checking every tool call
against those labels before it runs is the idea behind two earlier designs:

- **CaMeL**, *Defeating Prompt Injections by Design* (Google DeepMind,
  [arXiv:2503.18813](https://arxiv.org/abs/2503.18813)): a planning model that never sees
  untrusted data, a quarantined model that reads it without tools, and an interpreter that
  tracks capabilities on every value. Research code:
  [google-research/camel-prompt-injection](https://github.com/google-research/camel-prompt-injection).
- **FIDES**, *Securing AI Agents with Information-Flow Control* (Microsoft,
  [arXiv:2505.23643](https://arxiv.org/abs/2505.23643)): integrity and confidentiality labels,
  combined so the most restrictive wins, enforced before a tool runs. It ships as an
  experimental feature of [microsoft/agent-framework](https://github.com/microsoft/agent-framework).

Our taint tracking is a small version of the same idea. What this repository adds is the
test bench around it: a scripted model that obeys every injected instruction, leak scoring from
the attacker's side (encoded, reversed and split secrets count), attackers that adapt within a
run or across runs or explore for secrets, approver fatigue, an optional deception layer, and
real-model results with ranges. The scenarios follow the AgentDojo style
([ethz-spylab/agentdojo](https://github.com/ethz-spylab/agentdojo)).

**Standards.** The attacks and defenses map to MITRE ATLAS and the OWASP lists; see the
[threat model](threat-model.md#9-mapping-to-mitre-atlas-and-owasp).
