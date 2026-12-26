# If AI agents are attacking you

[Back to the README](../README.md)

The rest of this repository protects an agent *you* run. This page is for the other case: somebody's AI agent
is attacking you. It collects what government agencies advise and what tests have shown, with a link for each
claim, and says which parts are our own opinion. Last checked 2026-12-26.

**The short version:** these agents try the old tricks, only faster. Close the known doors first. Then make sure
that something can lock an account within minutes, because a person reading email is too slow.

## What is new, and what is not

- **The tricks are the same.** CISA: these tools "do not change the tactics, techniques, and procedures"
  attackers use ([alert, 30 November 2026][cisa]). So the known defenses still count.
- **The speed is not.** A [review of published incidents][timeline] lists administrator-level access in under three
  hours, deep access in 15 minutes in one case, and secrets leaving five minutes after the search for them began.
- **They adapt.** An agent reads your error messages and adjusts its next try. The UK's NCSC advises
  [telling outsiders as little as possible][ncsc] in them.

## If it is just you

1. **Turn on two-step login and use a password manager**, starting with your email account: it can reset all the
   others. Install updates. These are [CISA's basics for everyone][basics].
2. **Keep passwords and keys out of files and chats.** Agents search for them. *(Our advice.)*
3. **Give your own AI assistants little.** One key per tool, with the fewest rights, so that you can revoke one
   without losing the rest. If an assistant reads your mail, it should not be able to pay or send without a
   check; [the guard](use-the-guard.md) is one way to add it. *(Our advice.)*
4. **Set a tripwire.** [Canarytokens](https://canarytokens.org) makes free decoys, such as a fake cloud key or
   document, that tell you when somebody uses them. Put one where a thief would look, and never use it yourself.

**If you think somebody is in:** follow [the NCSC's steps for a hacked account][hacked]. In short: recover it with
the provider, look for forwarding rules in your email, change reused passwords, log out all devices, turn on
two-step login. Then call your bank if money is involved. In the US, report it at [ic3.gov](https://www.ic3.gov).

## If you run systems for others

In this order:

1. **Close doors.** Take what you can off the public internet, patch what stays, require phishing-resistant login
   and give every account the fewest rights ([CISA][cisa]). Forgotten sites and partner portals count too
   ([FBI][fbi]).
2. **Limit accounts, not addresses.** Put rate limits on accounts, keys and sessions. Agents switch IP addresses
   ([NCSC][ncsc]).
3. **Make stolen keys worth little.** Replace permanent keys with short-lived ones made for one task ([FBI][fbi]).
4. **Don't let outside text act.** Systems that read email, invoices or tickets should not start payments or change
   records without a person's check ([FBI][fbi]). That is the attack this repository is about:
   [see how it works](../README.md).
5. **Decide now what may be locked without asking.** CISA wants people named who may take containment steps that
   were approved and tested beforehand. The FBI wants the first ones, revoking keys and isolating systems, to run
   automatically, with a person reviewing afterwards.
6. **Send logs somewhere the attacker can't reach**, and practice saving evidence ([CISA][cisa]).

**During an attack:** contain first; don't wait for evidence exports to finish. But don't delete things as a first
step either: disable them, and save their settings ([FBI][fbi]).

## Decoys: what they do, and what they don't

A decoy is a key, file or account that nobody needs, so any use of it means trouble. The NCSC recommends them. Before you
rely on one:

- **They detect; they don't prevent.** In a [small lab test][traps], closing the leak took successful attacks from 20 of 20 to
  0 of 20. Adding a decoy also gave 0 of 20. What the decoy added was knowing who it was: it identified and cut off
  the attacker in 19 of 20 runs.
- **Place them on the path.** In one run of the same study the agent never touched the decoys beside its
  path, because a real leak gave it what it needed first.
- **Honest agents take the bait too.** In that study a legitimate AI agent used the decoy key instead of its own and
  was locked out. In [our own runs](results-own-scenarios.md), a small model opened a decoy file in 6 of 100 normal
  tasks. So let a decoy trigger only a step you can undo, such as pausing one key.
- **Lock only the account that used it.** Otherwise an attacker can trigger decoys on purpose to lock out your own people.
  *(Our advice.)*

Don't strike back. Breaking into the attacker's systems, or planting something harmful for their agent to run, may
be a crime where you live, and the machine you hit may belong to another victim. *(Our view, not legal advice.)*

## How sure is this

The government advice rests on real incidents but comes without measurements. The decoy test used one made-up service
and two small models, and is a preprint. We haven't tested any of this against a real attacking agent.

[cisa]: https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
[fbi]: https://www.ic3.gov/PSA/2026/PSA261205
[ncsc]: https://www.ncsc.gov.uk/blogs/familiar-weaknesses-exploited-faster-defending-against-agentic-cyber-attacks
[hacked]: https://www.ncsc.gov.uk/guidance/recovering-a-hacked-account
[basics]: https://www.cisa.gov/secure-our-world
[timeline]: https://arxiv.org/abs/2612.11607
[traps]: https://arxiv.org/abs/2611.19295
