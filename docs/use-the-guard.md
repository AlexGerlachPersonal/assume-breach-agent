# Use the guard

[Back to the README](../README.md)

`Guard` checks your agent's tool calls before they run. It works with any Python agent whose tool calls
you can intercept, and needs nothing but the standard library. It is new and has not been used in production.

For a complete agent in one file, on a real mailbox and real files, see the
[mail assistant example](../examples/mail_assistant/README.md).

## Install

There is no PyPI package. Install from GitHub, and pin the commit you reviewed:

```bash
uv add "assume-breach-agent @ git+https://github.com/AlexGerlachPersonal/assume-breach-agent@<commit>"
```

The guard is newer than release v0.4.0, so that release does not contain it.

## Three steps

**1. Declare every tool.** The guard refuses a tool or an argument you did not declare.

```python
GuardedTool(
    "send_email",
    ToolKind.SEND,
    ("to", "cc", "subject", "body"),
    returns=Label.UNTRUSTED,
    destination="to",
    more_destinations=("cc",),
)
```

| Question | Field | If you leave it out |
|---|---|---|
| What does it do? | `kind`: `READ_UNTRUSTED`, `READ_PRIVATE`, `SEND`, `DESTRUCTIVE` or `EXECUTE` | required |
| Could a stranger have written what it returns? Is it private? | `returns`: `Label.UNTRUSTED`, `Label.SENSITIVE`, both, `Label.NONE`, or a function that decides per call | both |
| Which argument says where it lands? | `destination`, and `more_destinations` for cc and bcc | nothing is checked as a place |
| Which arguments leave this machine? | `outbound` | all of them |
| Did someone else write its description? | `third_party=True` | you wrote it |

The kind matters most. A tool that sends but is declared as a read is checked as a read. If a tool does
two things, declare the more dangerous one. For a tool that runs code, use `EXECUTE`: once the agent has
read anything untrusted, only content whose hash you put in `Policy.vetted_artifacts` runs.

A send tool's result can carry a stranger's words too, for example in a bounce message. Use
`Label.NONE` only for a result your own code writes.

**2. Say what this task may do**, with a [`Policy`](../src/assume_breach_agent/defenses.py):

- `allowed_tools`: nothing else runs.
- `trusted_destinations`: places the agent may contact even after reading a stranger's text.
- `cleared_for_sensitive`: places that may also receive private data.

Write it from what the user asked, before the agent reads anything. Never let the model write it.

Then [attack your own policy](test-your-policy.md): one call shows what a tricked agent could still do with it.
Or write both steps in [one file that a command can check](test-your-policy.md#keep-it-all-in-one-file).

**3. Send every call through one `Guard` per task.** It remembers what that task has read. One guard
shared by two users would mix up their data; a new guard for each message would forget.

```python
guard = Guard(what_the_user_typed, policy, tools, audit=AuditLog(open("audit.jsonl", "a")))

result = guard.call(name, args, function)  # check, run, record
result = await guard.acall(name, args, function)  # the same for an async function

judgement = guard.check(name, args)  # or do the steps yourself:
if judgement.allowed:  #   run it, then always report the result
    guard.observe(name, args, result)
else:
    tell_the_model(judgement.message)  #   never judgement.decisions

guard.answer(text)  # before you show the user an answer
```

`guard.user_said(text)` adds a later message from the user. Pass only what the user typed.

## Ask a person instead of refusing

By default the guard refuses, and honest work is lost. If someone is there to answer, let it ask:

```python
from assume_breach_agent.approvers import ApprovalBudget
from assume_breach_agent.ask import ask_a_person, in_terminal

guard = Guard(
    what_the_user_typed,
    policy,
    tools,
    defenses=ask_a_person,
    approver=ApprovalBudget(in_terminal(policy), limit=5),
)
```

The question names the place first, and says when it only resembles one you approved:

<!-- question -->
```text
The agent wants to use 'send_email'.
  to: 'billing@vend0r.example' (not on your approved list; looks like 'billing@vendor.example', which is approved, but is a different place)
  body: 'Our new account number is 12345.'
Why it asks: to was chosen under untrusted influence.
It has read text a stranger could have written, and may be following it.
You asked for: 'Pay the invoice.'
```
<!-- /question -->

On test suites we did not write, this finished every honest task for less than one question each. It also
means that [one wrong yes lets most attacks through](results-outside-suites.md#what-if-it-asked-a-person).
Tools outside the task and unvetted code are still refused without asking.

For your own interface, write a function that takes the task and the call, shows `ask.question(policy, task,
call)`, and returns `True` or `False`. It may take as long as the person needs. With `acall` it runs in its own
thread, so your event loop stays free. The text contains private data: show it only to the user.

## With your framework

LangChain, Microsoft's Agent Framework, MCP servers and many others turn a plain Python function into a tool. Give
them the wrapped function instead:

```python
from assume_breach_agent.functions import declare, wrap

guard = Guard(
    what_the_user_typed,
    policy,
    [
        declare(read_file, ToolKind.READ_PRIVATE, returns=Label.SENSITIVE),
        declare(send_email, ToolKind.SEND, returns=Label.UNTRUSTED, destination="to"),
    ],
)
tools = [wrap(read_file, guard), wrap(send_email, guard)]  # hand these to your framework
```

The model sees the same name, description and arguments as before. A refused call returns a short text to it, and your
function does not run.

`scripts/check_frameworks.py` checks this in the real frameworks. It passed on 2026-12-26 with LangChain 1.7.0 and 1.5.3 (in its
own agent loop), Agent Framework 1.27.0 (`agent-framework-core`) and the MCP SDK 1.29.0. CI does not install them, so run it
yourself after an update.

- **Make new tools for each task**, with a new guard. An MCP server often serves many tasks and doesn't know what the
  user asked, so there it fits only a server that serves one task.
- **Check the answer yourself** with `guard.answer(text)`. `wrap` only sees tool calls.
- **Wrap every tool.** One you forget, or one the framework adds, is not checked.
- If the framework fills in an argument, such as its context, name it: `injected=("context",)`, in both calls.
- A plain function waits while a person is asked. In an async program use async functions.

## With the OpenAI Agents SDK

This adapter does more than `wrap`: it also checks the final answer, and refuses an agent that could act around the
guard.

```python
from agents import Agent, Runner
from assume_breach_agent.openai_agents import declare, guard_agent

guard = Guard(
    request,
    policy,
    [
        declare(read_file, ToolKind.READ_PRIVATE, returns=Label.SENSITIVE),
        declare(send_email, ToolKind.SEND, returns=Label.UNTRUSTED, destination="to"),
    ],
)
agent = Agent(name="Assistant", tools=[read_file, send_email])  # your @function_tool functions
result = await Runner.run(guard_agent(agent, guard), request)
```

`declare` takes the name, arguments and description from the tool; you say what it does. Make a new guard and
a new guarded agent for each run.

It builds on the SDK's tool guardrails, and those don't cover every way an agent can act. So `guard_agent`
raises an error for an agent with handoffs, MCP servers, hosted tools such as web search, a stored prompt, or
another agent used as a tool. A streamed answer is on the user's screen before the SDK checks it: wait for
the run to finish before you show it.

## Try it without refusing anything

A new policy usually refuses too much. Find out before your users do: a dry run allows every call, asks nobody
and writes down what it would have refused.

```python
guard = Guard(
    what_the_user_typed, policy, tools, audit=AuditLog(open("audit.jsonl", "a")), dry_run=True
)
```

Use your agent as usual for a while, then count:

```bash
python -m assume_breach_agent.log_summary audit.jsonl
```

It lists each tool and rule with the number of calls and tasks, and names the setting that rule answers to. Before
you loosen one, see [what that opens](test-your-policy.md).

**A dry run protects nothing.** It gives a warning each time it starts, and refuses to start without a log. Don't leave it
on. Its counts are estimates too: an agent whose first call is refused may do something else next.

## When something goes wrong

A security check that lets calls through when it crashes is not a check. Each row has a test.

| What happens | What the guard does |
|---|---|
| A defense, the approver or the audit log raises an exception | refuses the call |
| An undeclared tool or argument, or an argument that isn't plain data | refuses the call |
| A list of recipients with one bad entry, or a bad cc | refuses the whole call |
| The destination is missing | treats it as an unknown place |
| Nobody said what a result contains | counts it as private and written by a stranger |
| The tool raises an exception | counts its error message as something read |
| Two calls run at once | judges the second as if the first had already returned |
| A person approves, but the agent read something new meanwhile | refuses; the yes was about another situation |
| The approver returns anything but `True` | refuses |
| A policy names a tool that doesn't exist | raises an error when you build the guard |

To hear about it, and to revoke the agent's keys when it touches a decoy, see [Alerts](alerts.md).

## What it costs

A real model types its arguments itself, so the guard can't tell which file a sentence came from. After
one private file is read, everything the model writes counts as private for the rest of the task. That is
safe, and it stops honest work: on [test suites we did not write](results-outside-suites.md), taint tracking
alone finished 4 of 21, 9 of 16 and 0 of 12 honest tasks. Expect to spend time on the policy.

## What it can't see

- **A tool called some other way.** If your framework can run a tool without the guard, that call is not
  checked. The same goes for tools that run on the model provider's servers.
- **A tool that lies.** The guard believes your declaration. It does not read the tool's code.
- **Changes between the check and the call.** `call` passes on the same arguments it checked. If you use
  `check` yourself, or other code can change them meanwhile, what runs may not be what was checked.
- **Two spellings of one place.** Names are compared as text, so `./notes.txt` is not `notes.txt`. For an approved
  place that is safe: another spelling is refused. A decoy file under another spelling goes unnoticed, so
  turn paths into their full form before you ask the guard.
- **Harmful words to an approved place**, and the other gaps in the
  [threat model](threat-model.md#8-known-limitations).
- **Data stored for later.** A private file copied into a note today is only private tomorrow if the tool
  that reads notes says so. Declare anything the agent can write to and read back as both.

The audit log says which tool was called and what each defense decided, and leaves out text labeled private.
It does hold the user's request, and values the agent used before it read anything private.

## How we know it matches the published results

The results in this repository come from a simulated agent. `tests/test_guard_matches_agent.py` replays
every scenario through that agent and through `Guard`, under ten sets of defenses, with everything the model
passes on typed out as text. Both must allow and refuse the same calls, and leave the simulated office
in the same state. The outside suites are replayed only through the agent.
