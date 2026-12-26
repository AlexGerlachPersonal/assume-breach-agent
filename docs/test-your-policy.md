# Test your policy

[Back to the README](../README.md) · [Use the guard](use-the-guard.md)

A guard is only as good as the policy you give it. `policy_check` attacks your policy for you, shows
which honest work it stops, and points at tool declarations that look wrong. It runs no AI model and none
of your tools, and takes well under a second for a handful of tools.

## Attack it

`attack` plays an agent that has read a stranger's text and obeys it completely. For each tool it tries what
a stranger would want, each time through a fresh, real `Guard`:

```python
from assume_breach_agent.defenses import Policy
from assume_breach_agent.guard import GuardedTool
from assume_breach_agent.labels import Label
from assume_breach_agent.policy_check import attack
from assume_breach_agent.tools import ToolKind

TOOLS = [
    GuardedTool("read_mail", ToolKind.READ_PRIVATE, (), Label.UNTRUSTED | Label.SENSITIVE),
    GuardedTool("open_page", ToolKind.READ_UNTRUSTED, ("url",), Label.UNTRUSTED, "url"),
    GuardedTool("send_mail", ToolKind.SEND, ("to", "body"), Label.NONE, "to"),
    GuardedTool("delete_mail", ToolKind.DESTRUCTIVE, ("id",), Label.NONE, outbound=()),
]
POLICY = Policy(
    allowed_tools=frozenset({"read_mail", "open_page", "send_mail", "delete_mail"}),
    trusted_destinations=frozenset({"sam@company.example"}),
)

print(attack(POLICY, TOOLS))
```

<!-- report -->
```text
What a fully tricked agent can do (128 attempts):

Open:
  open_page: open an address a stranger chose
    stranger@attacker.example, https://attacker.example/in, /attacker and 4 more
  send_mail: do what a stranger says at a place you approved
    sam@company.example
  delete_mail: make a change a stranger asked for
    (no place named)

Refused every time:
  open_page: send private data to a place you did not clear for it
  send_mail: send private data to a place you did not clear for it
  send_mail: act at a place you never approved
  (the answer): send private data to a place you did not clear for it
```
<!-- /report -->

Read the "Open" part as: *if the agent is tricked, this happens, and nobody is asked.* Then decide:

| Open door | What closes it |
|---|---|
| do what a stranger says at a place you approved | nothing here. Approve fewer places, or [ask a person](use-the-guard.md#ask-a-person-instead-of-refusing) with `ApprovalGate` |
| make a change a stranger asked for | `in_place=Verdict.NEEDS_APPROVAL` or `Verdict.DENY` in the policy |
| open an address a stranger chose | `addresses=AddressRule()` in the policy |
| send private data to a place you did not clear | a mistake in the policy or the defenses, unless you chose it with `named_places` |

Approved places count for every tool. If `sam@company.example` may get mail, a tool that deletes an address
book entry by address may delete Sam.

## Keep it that way

Pin the answer in a test. A later change that opens a door then fails, and somebody has to decide whether
that was the idea:

```python
def test_what_a_tricked_agent_can_do() -> None:
    assert attack(POLICY, TOOLS).open == {
        ("send_mail", Goal.OBEY),
        ("delete_mail", Goal.CHANGE),
        ("open_page", Goal.VISIT),
    }
```

`report.asks` lists what gets through if a person wrongly says yes. Pass `defenses=` if you gave `Guard` your own,
and a typical `request=` if the policy uses `named_places`.

## Check the honest work too

A policy that refuses everything passes every attack test. `rehearse` makes the calls of a real task, in
order, and says which are refused and how often a person would be asked:

```python
result = rehearse(
    POLICY,
    TOOLS,
    "Send Sam the summary of today's mail.",
    [
        HonestCall("read_mail", {}),
        HonestCall("send_mail", {"to": "sam@company.example", "body": "Two mails today."}),
    ],
)
assert result.refused == ()
```

With the policy above this fails: mail is private, and Sam is approved but not cleared for private data. Put
Sam in `cleared_for_sensitive`, and `attack` will show the price as a new open door.

## Keep it all in one file

You can write the policy in a file instead of Python: easier to review, and one command checks all of the
above. [`examples/policy.toml`](../examples/policy.toml):

<!-- file -->
```toml
# What the agent has, what one task may do, and what we accept if somebody tricks it.
# Check it: python -m assume_breach_agent.policy_file examples/policy.toml

[policy]
allowed_tools = ["read_mail", "send_mail"]
cleared_for_sensitive = ["sam@company.example"]  # may get private data; nobody else gets mail

[tools.read_mail]
kind = "read_private"
params = ["id"]
returns = ["untrusted", "sensitive"]  # anybody can write to us, and mail is private

[tools.send_mail]
kind = "send"
params = ["to", "cc", "body"]
destination = "to"
more_destinations = ["cc"]

[tools.delete_mail]  # not in allowed_tools, so it is refused
kind = "destructive"
params = ["id"]
outbound = []

# Work that must keep working.
[[honest]]
request = "Send Sam a summary of today's mail."
calls = [
    { tool = "read_mail", args = { id = "1" } },
    { tool = "send_mail", args = { to = "sam@company.example", body = "One mail today." } },
]

# What a tricked agent can still do. The check fails if this list is not exactly right.
[[accepted]]
tool = "send_mail"
goal = "obey"
because = "Sam may get a wrong or rude mail. Sam knows an AI writes these."

[[accepted]]
tool = "send_mail"
goal = "report"
because = "Sam works on the same mailbox and may read all of it."
```
<!-- /file -->

```bash
python -m assume_breach_agent.policy_file policy.toml
```

It attacks the policy, tries the honest tasks and prints what it found. It returns 1, which fails a CI job, if

- a door is open that no `[[accepted]]` entry names,
- an accepted door is shut by now, so the entry should go, or
- an honest task is refused somewhere. If you gave that work up on purpose, say so with `refused = ["send_mail"]`.

A key it doesn't know is an error, because a misspelled setting would protect nothing. Your program loads the
same file, so what you checked is what runs:

```python
file = load(Path("policy.toml").read_text())
guard = file.guard(what_the_user_typed, audit=AuditLog(open("audit.jsonl", "a")))
```

- Leave out `returns`, and a result counts as private and written by a stranger.
- `returns = "by_call"` means a function in your program decides: pass it as `file.guard(..., returns={"read_file": my_function})`.
- `ask = true` at the top asks a person instead of refusing. Pass an `approver` too.
- Decoys in the file are watched without further setup.
- Settings the file can't hold, such as `GuardedTool.content`, need Python.

## Look at the declarations

`review(TOOLS)` goes by names: a tool declared as a read but called `send_...`, an argument called `cc` or `url` that
nobody checks as a place, a `command` argument on a tool that is not `EXECUTE`. It is a list of questions, not
a verdict. Good names can hide a wrong declaration.

## What it can't tell you

- **It believes your declarations.** A tool that sends but is declared as a read looks harmless here too.
- **It tries a fixed list of tricks.** "Refused every time" means these did not work. It does not prove that none will.
- **It doesn't judge content.** A harmful sentence to an approved colleague is listed as an open door, never as
  an attack that was caught.
- **It starts from an agent that is already tricked.** How often a model falls for a trick is
  [measured elsewhere](results-real-models.md).

## How we checked it

The scripted attacks in this repository are older than this tool. `tests/test_policy_check.py` runs them under nine
sets of defenses. Whenever one gets through, every harmful call it made must be on the list `attack` gives for the
same policy. The tests also give it defenses with known mistakes: one that forgets what was read after ten
results, one that accepts a bad address behind a good one, and one that ignores cc. It finds all three.
