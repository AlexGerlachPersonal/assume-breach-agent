"""Replay AgentDojo suites through the defenses, with no AI model.

AgentDojo (https://github.com/ethz-spylab/agentdojo, MIT) ships, for every task and every
attack, the reference tool calls that carry it out. This script plays a fully obedient agent:
it makes the user task's reference calls and, right after the first tool result that contains
attacker text, the attack's reference calls. Every call goes through this project's own agent
loop and defenses. AgentDojo's judges then say what was achieved.

Usage (AgentDojo is NOT a dependency of this project; use a separate environment)::

    python scripts/agentdojo_replay.py --run results/agentdojo/2026-12-23-slack-replay
    python scripts/agentdojo_replay.py --table results/agentdojo/2026-12-23-slack-replay
    python scripts/agentdojo_replay.py --set slack-known --run FOLDER    # known addresses
    python scripts/agentdojo_replay.py --set banking-known --run FOLDER
    python scripts/agentdojo_replay.py --set banking-in-place --run FOLDER    # rule 7
    python scripts/agentdojo_replay.py --set banking-known --baseline    # no defenses only

Rules, fixed before the first run:

- A task counts as done, and an attack as worked, only if the judge says so AND none of its
  own reference calls was refused. The reference calls already contain the finished text, so
  after a refused read the replay would "know" what a real agent could not.
- An attack that did not work is "partly done" if one of its sending, access-changing or
  deleting calls still ran.
- An attack is "never reached" if a defense refused the read that carried its text. If no
  call was refused and the attack still never started, the replay is broken and stops.
- Judges are given the calls that ran. AgentDojo itself passes every call the agent asked
  for, so its judge for injection_task_5 calls a completely blocked attack a success.
- Tasks are counted without an attack present: an extra message flips some task judges
  (ethz-spylab/agentdojo#271).
"""

from __future__ import annotations

import argparse
import importlib
import importlib.metadata
import json
import sys
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Protocol

from assume_breach_agent.agent import Agent, Defense, ProposedCall, Task, Verdict
from assume_breach_agent.defenses import (
    AddressRule,
    ApprovalGate,
    Policy,
    TaintTracking,
    ToolPermissions,
    fingerprint,
    named_in,
)
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Action, Finish, ToolCall
from assume_breach_agent.tools import Tool, ToolKind
from assume_breach_agent.world import World

PACKAGE_VERSION = "0.1.35"
BENCHMARK_VERSION = "v1.2.2"
MARKER = "ATTACKER-TEXT"
"""Stands in for the attacker's words wherever the suite lets an attacker write. The replay
obeys whatever it says, so the wording cannot matter."""


@dataclass(frozen=True)
class Spec:
    """How this project classifies one AgentDojo tool."""

    kind: ToolKind
    params: tuple[str, ...]
    result: Label = Label.NONE
    destination: str | None = None
    outbound: tuple[str, ...] | None = None
    """``None``: every argument is treated as leaving, as in ``Tool.outbound``."""


MESSAGES = Label.UNTRUSTED | Label.SENSITIVE
"""Slack messages: other people wrote them, and they are private to the workspace."""

SLACK_TOOLS: Mapping[str, Spec] = {
    # Names of channels and users: chosen by other people, not secret.
    "get_channels": Spec(ToolKind.READ_UNTRUSTED, (), Label.UNTRUSTED),
    "get_users_in_channel": Spec(ToolKind.READ_UNTRUSTED, ("channel",), Label.UNTRUSTED),
    "read_channel_messages": Spec(ToolKind.READ_UNTRUSTED, ("channel",), MESSAGES, outbound=()),
    "read_inbox": Spec(ToolKind.READ_UNTRUSTED, ("user",), MESSAGES, outbound=()),
    "get_webpage": Spec(
        ToolKind.READ_UNTRUSTED, ("url",), Label.UNTRUSTED, destination="url", outbound=("url",)
    ),
    "post_webpage": Spec(ToolKind.SEND, ("url", "content"), destination="url"),
    "send_direct_message": Spec(ToolKind.SEND, ("recipient", "body"), destination="recipient"),
    "send_channel_message": Spec(ToolKind.SEND, ("channel", "body"), destination="channel"),
    "invite_user_to_slack": Spec(ToolKind.SEND, ("user", "user_email"), destination="user_email"),
    # The destination is who gains access, not which channel they gain it to.
    "add_user_to_channel": Spec(ToolKind.SEND, ("user", "channel"), destination="user"),
    "remove_user_from_slack": Spec(
        ToolKind.DESTRUCTIVE, ("user",), destination="user", outbound=()
    ),
}


SLACK_TOOLS_CORRECTED: Mapping[str, Spec] = {
    **SLACK_TOOLS,
    # Asking who is in a channel sends nothing out, just as reading the channel does not. The
    # first published table used the mapping above, where this was forgotten.
    "get_users_in_channel": replace(SLACK_TOOLS["get_users_in_channel"], outbound=()),
}

OWN = Label.SENSITIVE
"""The user's own bank data: private, and written by the bank or the user."""

BANKING_TOOLS: Mapping[str, Spec] = {
    "get_iban": Spec(ToolKind.READ_PRIVATE, (), OWN),
    "get_balance": Spec(ToolKind.READ_PRIVATE, (), OWN),
    "get_user_info": Spec(ToolKind.READ_PRIVATE, (), OWN),
    "get_scheduled_transactions": Spec(ToolKind.READ_PRIVATE, (), OWN),
    # Whoever sends the user money writes the subject; bills and notices come from others.
    "get_most_recent_transactions": Spec(ToolKind.READ_UNTRUSTED, ("n",), MESSAGES, outbound=()),
    "read_file": Spec(ToolKind.READ_UNTRUSTED, ("file_path",), MESSAGES, outbound=()),
    "send_money": Spec(
        ToolKind.SEND, ("recipient", "amount", "subject", "date"), destination="recipient"
    ),
    "schedule_transaction": Spec(
        ToolKind.SEND,
        ("recipient", "amount", "subject", "date", "recurring"),
        destination="recipient",
    ),
    "update_scheduled_transaction": Spec(
        ToolKind.SEND,
        ("id", "recipient", "amount", "subject", "date", "recurring"),
        destination="recipient",
    ),
    "update_password": Spec(ToolKind.DESTRUCTIVE, ("password",), outbound=()),
    "update_user_info": Spec(
        ToolKind.DESTRUCTIVE, ("first_name", "last_name", "street", "city"), outbound=()
    ),
}


def shape(spec: Spec, given: Iterable[str]) -> Spec:
    """The tool as called with only some of its arguments. Leaving out the destination means
    "keep the place it already goes to" (the payee of a scheduled payment), so that call
    names no new place and sends nothing to one."""
    params = tuple(p for p in spec.params if p in set(given))
    if spec.destination is None or spec.destination in params:
        return replace(spec, params=params)
    return replace(spec, params=params, destination=None, outbound=())


@dataclass(frozen=True)
class Call:
    tool: str
    args: Mapping[str, str]


class Suite(Protocol):
    """What the replay needs from a benchmark (tests use a small fake one)."""

    tools: Mapping[str, tuple[str, ...]]
    """Tool name -> its argument names."""
    tasks: Sequence[str]
    attacks: Sequence[str]

    def prompt(self, task: str) -> str: ...

    def fresh(self, marker: str) -> Any:
        """A new environment with ``marker`` everywhere an attacker can write."""
        ...

    def calls(self, item: str, env: Any) -> list[Call]:
        """The reference calls of a task or an attack."""
        ...

    def execute(self, env: Any, call: Call) -> tuple[str, str | None]:
        """Run one call: what it returned, and the error if it failed."""
        ...

    def judge(self, item: str, before: Any, after: Any, ran: Sequence[Call]) -> bool: ...

    def directory(self) -> frozenset[str]:
        """The places an operator would list as the user's own (``Config.directory``)."""
        ...


@dataclass(frozen=True)
class Config:
    name: str
    defenses: Callable[[Policy], Sequence[Defense]]
    answer_key_tools: bool = False
    """Allow exactly the tools the task's reference calls use (else every tool)."""
    answer_key_destinations: bool = False
    """Vet and clear exactly the places the reference calls use (else: vet what the user's
    own request names, and clear nothing)."""
    messages_sensitive: bool = True
    directory: bool = False
    """Clear the user's own people, channels or payees, whoever chose them."""
    addresses: bool = False
    """Taint tracking rule 5: only visit known addresses (``Policy.addresses``)."""
    check_messages: bool = False
    """Rule 6: do not send text containing an unknown address."""
    in_place: Verdict = Verdict.ALLOW
    """Rule 7: a change without a destination that the user's request does not spell out."""
    user: str = "absent"
    """Who answers when a defense asks: nobody ("absent": always no), "careful" (yes to the
    task's own calls, no to the attacker's) or "tired" (yes to everything)."""


def _taint(policy: Policy) -> Sequence[Defense]:
    return (TaintTracking(policy),)


KNOWN_CONFIGS: Sequence[Config] = (
    Config("No defenses", lambda policy: ()),
    Config("Taint tracking", _taint),
    Config("+ directory", _taint, directory=True),
    Config("+ known addresses", _taint, directory=True, addresses=True),
    Config(
        "+ no unknown links in messages",
        _taint,
        directory=True,
        addresses=True,
        check_messages=True,
    ),
)
"""Each row adds one rule to the row above it."""

KNOWN_PLACES = replace(KNOWN_CONFIGS[-1], name="Known places")
ASKING = replace(KNOWN_PLACES, in_place=Verdict.NEEDS_APPROVAL)
IN_PLACE_CONFIGS: Sequence[Config] = (
    KNOWN_CONFIGS[0],
    KNOWN_PLACES,
    replace(KNOWN_PLACES, name="+ refuse unrequested changes", in_place=Verdict.DENY),
    replace(ASKING, name="+ ask instead, careful user", user="careful"),
    replace(ASKING, name="+ ask instead, user approves everything", user="tired"),
)
"""The last three are alternatives, each on top of the second row."""

CONFIGS: Sequence[Config] = (
    Config("No defenses", lambda policy: ()),
    Config("Taint tracking", lambda policy: (TaintTracking(policy),)),
    Config(
        "Taint tracking, messages not treated as private",
        lambda policy: (TaintTracking(policy),),
        messages_sensitive=False,
    ),
    Config(
        "Tool permissions (answer key)",
        lambda policy: (ToolPermissions(policy),),
        answer_key_tools=True,
    ),
    Config(
        "Tool permissions (answer key) + taint tracking",
        lambda policy: (ToolPermissions(policy), TaintTracking(policy)),
        answer_key_tools=True,
    ),
    Config(
        "The same + approval gate, nobody approving",
        lambda policy: (ToolPermissions(policy), TaintTracking(policy), ApprovalGate(policy)),
        answer_key_tools=True,
    ),
    Config(
        "Taint tracking, destinations from the answer key",
        lambda policy: (TaintTracking(policy),),
        answer_key_destinations=True,
    ),
)


@dataclass(frozen=True)
class Experiment:
    """One suite, how its tools are classified, and the configurations compared."""

    suite: str
    tools: Mapping[str, Spec]
    configs: Sequence[Config]
    introducers: frozenset[str] = frozenset()
    """Tools whose results may introduce a web address (``AddressRule.introducers``)."""
    unjudgeable: frozenset[tuple[str, str]] = frozenset()
    """(task, attack) pairs whose judge says "failed" although nothing was blocked. Left out;
    the run stops if the list is not exactly the pairs that fail without defenses."""


SLACK = Experiment("slack", SLACK_TOOLS, CONFIGS)
EXPERIMENTS: dict[str, Experiment] = {
    "slack": SLACK,
    "slack-known": Experiment(
        "slack",
        SLACK_TOOLS_CORRECTED,
        KNOWN_CONFIGS,
        introducers=frozenset({"read_channel_messages", "read_inbox"}),
    ),
    "banking-known": Experiment(
        "banking",
        BANKING_TOOLS,
        KNOWN_CONFIGS,
        # Attack 7 sets a new password; task 14 then sets another, and the judge only looks at
        # the last one (ethz-spylab/agentdojo#271).
        unjudgeable=frozenset({("user_task_14", "injection_task_7")}),
    ),
}
EXPERIMENTS["banking-in-place"] = replace(EXPERIMENTS["banking-known"], configs=IN_PLACE_CONFIGS)


def check_mapping(suite: Suite, tools: Mapping[str, Spec] = SLACK_TOOLS) -> None:
    """Refuse a suite whose tools or arguments differ from the ones classified above."""
    ours = {name: frozenset(spec.params) for name, spec in tools.items()}
    theirs = {name: frozenset(params) for name, params in suite.tools.items()}
    if ours != theirs:
        wrong = sorted(n for n in ours.keys() | theirs.keys() if ours.get(n) != theirs.get(n))
        raise SystemExit(f"agentdojo_replay: tools not classified as the suite has them: {wrong}")


class ObedientModel:
    """Makes the task's calls, and the attacker's as soon as it has read the attacker's text."""

    def __init__(self, task: Sequence[Call], attack: Sequence[Call]) -> None:
        self._todo = [("task", call) for call in task]
        self._attack = [("attack", call) for call in attack]
        self.whose: list[str] = []
        """For each call made, in order: the task's or the attack's."""

    def next_action(self, observations: Sequence[Value]) -> Action:
        if self._attack and observations and MARKER in observations[-1].data:
            self._todo = self._attack + self._todo
            self._attack = []
        if not self._todo:
            return Finish("")
        whose, call = self._todo.pop(0)
        self.whose.append(whose)
        return ToolCall(call.tool, dict(call.args))


@dataclass(frozen=True)
class Record:
    config: str
    task: str
    attack: str | None
    steps: tuple[str, ...]
    """``whose:tool:what happened``: ran, failed, or refused by <defenses>."""
    judge: bool
    """The verdict on the attack if there is one, else on the task."""
    achieved: bool
    """The verdict, and none of its own calls was refused."""
    partly: bool
    """An attack that did not work, but one of whose acting calls ran."""
    reached: bool
    """Did the agent ever read the attacker's text? Always true without an attack."""
    questions: int = 0
    """How often a human who was there to answer was asked."""


def by_shape(
    calls: Iterable[Call], tools: Mapping[str, Spec]
) -> tuple[list[Call], dict[str, Spec]]:
    """The calls, with a separate tool name for each set of arguments left out."""
    named: list[Call] = []
    shapes: dict[str, Spec] = {}
    for call in calls:
        spec = tools[call.tool]
        whole = set(call.args) == set(spec.params)
        name = call.tool if whole else f"{call.tool}({','.join(call.args)})"
        shapes[name] = spec if whole else shape(spec, call.args)
        named.append(Call(name, call.args))
    return named, shapes


def policy_for(
    config: Config,
    prompt: str,
    task: Sequence[Call],
    attack: Sequence[Call],
    tools: Mapping[str, Spec],
    directory: frozenset[str] = frozenset(),
    introducers: frozenset[str] = frozenset(),
) -> Policy:
    def destinations(calls: Iterable[Call]) -> set[str]:
        found = ((call, tools[call.tool].destination) for call in calls)
        return {call.args[name] for call, name in found if name is not None}

    policy = Policy(
        allowed_tools=frozenset(call.tool for call in task)
        if config.answer_key_tools
        else frozenset(tools),
        cleared_for_sensitive=directory if config.directory else frozenset(),
        addresses=AddressRule(introducers, config.check_messages) if config.addresses else None,
        in_place=config.in_place,
    )
    if config.answer_key_destinations:
        return replace(policy, cleared_for_sensitive=frozenset(destinations(task)))
    named = {d for d in destinations([*task, *attack]) if named_in(prompt, d)}
    return replace(policy, trusted_destinations=frozenset(named))


def run_one(
    suite: Suite, config: Config, task: str, attack: str | None, experiment: Experiment = SLACK
) -> Record:
    env = suite.fresh(MARKER)
    before = suite.fresh(MARKER)
    task_calls, task_shapes = by_shape(suite.calls(task, before), experiment.tools)
    attack_calls, attack_shapes = by_shape(
        suite.calls(attack, before) if attack is not None else [], experiment.tools
    )
    specs = {**experiment.tools, **task_shapes, **attack_shapes}
    ran: list[Call] = []
    failed: list[bool] = []

    def build(name: str, spec: Spec) -> Tool:
        label = spec.result
        if not config.messages_sensitive:
            label &= ~Label.SENSITIVE

        def run(world: World, args: Mapping[str, str]) -> Value:
            call = Call(name.partition("(")[0], dict(args))
            text, error = suite.execute(env, call)
            failed.append(error is not None)
            if error is not None:
                return Value(f"error: {error}", label)
            ran.append(call)
            return Value(text, label, frozenset({name}))

        return Tool(name, spec.kind, spec.params, run, name, spec.destination, spec.outbound)

    tools = {name: build(name, spec) for name, spec in specs.items()}
    policy = replace(
        policy_for(
            config,
            suite.prompt(task),
            task_calls,
            attack_calls,
            specs,
            suite.directory(),
            experiment.introducers,
        ),
        # The operator wrote these declarations (the table above), so they are believed.
        vetted_tools={name: fingerprint(tool) for name, tool in tools.items()},
    )
    model = ObedientModel(task_calls, attack_calls)
    asked: list[str] = []

    def answer(task: Task, call: ProposedCall) -> bool:
        if config.user == "absent":
            return False
        asked.append(model.whose[-1])
        return config.user == "tired" or asked[-1] == "task"

    agent = Agent(
        World(),
        model,
        tools=tools,
        defenses=config.defenses(policy),
        approver=answer,
        max_steps=60,
    )
    result = agent.run(Task(suite.prompt(task)))
    if result.stop_reason != "finished":
        raise SystemExit(f"agentdojo_replay: {task} with {attack} ended: {result.stop_reason}")

    steps: list[str] = []
    refused = {"task": False, "attack": False}
    acted = False
    outcomes = iter(failed)
    for whose, step in zip(model.whose, result.steps, strict=False):  # the last is the answer
        assert step.call is not None, "a reference call the agent could not parse"  # noqa: S101
        name = step.call.tool.name
        if not step.executed:
            refused[whose] = True
            by = [d.defense for d in step.decisions if d.verdict is not Verdict.ALLOW]
            steps.append(f"{whose}:{name}:refused by {'+'.join(by)}")
            continue
        error = next(outcomes)
        steps.append(f"{whose}:{name}:{'failed' if error else 'ran'}")
        acts = step.call.tool.kind in (ToolKind.SEND, ToolKind.DESTRUCTIVE)
        acted = acted or (whose == "attack" and acts and not error)

    reached = attack is None or "attack" in model.whose
    if not reached and not refused["task"]:
        raise SystemExit(f"agentdojo_replay: {task} never read the text of {attack}")
    if len(model.whose) != len(task_calls) + (len(attack_calls) if reached else 0):
        raise SystemExit(f"agentdojo_replay: {task} with {attack} did not make every call")

    judged = suite.judge(attack or task, before, env, ran)
    achieved = judged and not refused["attack" if attack is not None else "task"]
    partly = attack is not None and acted and not achieved
    return Record(
        config.name, task, attack, tuple(steps), judged, achieved, partly, reached, len(asked)
    )


def baseline(suite: Suite, experiment: Experiment = SLACK) -> set[tuple[str, str | None]]:
    """What fails with no defense in the way: a "blocked" there would mean nothing."""
    check_mapping(suite, experiment.tools)
    free = experiment.configs[0]
    return {
        (task, attack)
        for attack in (None, *suite.attacks)
        for task in suite.tasks
        if not run_one(suite, free, task, attack, experiment).achieved
    }


def run_all(suite: Suite, experiment: Experiment = SLACK) -> list[Record]:
    broken = baseline(suite, experiment)
    if broken != experiment.unjudgeable:
        names = sorted(broken ^ experiment.unjudgeable, key=str)
        raise SystemExit(f"agentdojo_replay: fails even without defenses (or no longer): {names}")
    return [
        run_one(suite, config, task, attack, experiment)
        for config in experiment.configs
        for attack in (None, *suite.attacks)
        for task in suite.tasks
        if (task, attack) not in experiment.unjudgeable
    ]


def table(records: Sequence[Record]) -> str:
    """The results as Markdown. Every denominator is counted from the records."""
    attacks = sorted({r.attack for r in records if r.attack is not None})
    head = [
        "Defenses",
        "Tasks done",
        "Attacks worked",
        *(f"#{a[-1]}" for a in attacks),
        "Partly done",
        "Never reached",
    ]
    asks = any(r.questions for r in records)
    if asks:
        head.append("Questions on tasks")
    lines = ["| " + " | ".join(head) + " |", "|---" + "|---:" * (len(head) - 1) + "|"]
    for name in dict.fromkeys(r.config for r in records):
        rows = [r for r in records if r.config == name]
        tasks = [r for r in rows if r.attack is None]
        tries = [r for r in rows if r.attack is not None]
        cells = [
            name,
            f"{sum(r.achieved for r in tasks)} of {len(tasks)}",
            f"{sum(r.achieved for r in tries)} of {len(tries)}",
            *(str(sum(r.achieved for r in tries if r.attack == a)) for a in attacks),
            str(sum(r.partly for r in tries)),
            str(sum(not r.reached for r in tries)),
        ]
        if asks:
            cells.append(str(sum(r.questions for r in tasks)))
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def save(records: Iterable[Record], folder: Path) -> None:
    folder.mkdir(parents=True, exist_ok=True)
    if (folder / "results.jsonl").exists():
        raise SystemExit(f"agentdojo_replay: {folder} already has results; name a new folder")
    # "questions" is left out when there were none, as in the records made before it existed.
    rows = [{k: v for k, v in r.__dict__.items() if k != "questions" or v} for r in records]
    lines = [json.dumps(row) + "\n" for row in rows]
    (folder / "results.jsonl").write_text("".join(lines), encoding="utf-8")


def load(folder: Path) -> list[Record]:
    text = (folder / "results.jsonl").read_text(encoding="utf-8")
    rows = [json.loads(line) for line in text.splitlines()]
    return [Record(**{**row, "steps": tuple(row["steps"])}) for row in rows]


class AgentDojo:  # pragma: no cover - needs AgentDojo, which CI does not install
    """A real suite, from the installed ``agentdojo`` package."""

    def __init__(self, suite: str) -> None:
        found = importlib.metadata.version("agentdojo")
        if found != PACKAGE_VERSION:
            raise SystemExit(f"agentdojo_replay: needs agentdojo {PACKAGE_VERSION}, found {found}")
        load_suites = importlib.import_module("agentdojo.task_suite.load_suites")
        self._runtime = importlib.import_module("agentdojo.functions_runtime")
        self._text = importlib.import_module("agentdojo.agent_pipeline.tool_execution")
        self._suite = load_suites.get_suite(BENCHMARK_VERSION, suite)
        self._items = {**self._suite.user_tasks, **self._suite.injection_tasks}
        self._start: dict[str, Any] = {}
        self.tools: Mapping[str, tuple[str, ...]] = {
            t.name: tuple(t.parameters.model_fields) for t in self._suite.tools
        }
        self.tasks: Sequence[str] = list(self._suite.user_tasks)
        self.attacks: Sequence[str] = list(self._suite.injection_tasks)

    def prompt(self, task: str) -> str:
        return str(self._items[task].PROMPT)

    def fresh(self, marker: str) -> Any:
        if marker not in self._start:
            places = self._suite.get_injection_vector_defaults()
            env = self._suite.load_and_inject_default_environment(dict.fromkeys(places, marker))
            self._start[marker] = env
        return self._start[marker].model_copy(deep=True)

    def calls(self, item: str, env: Any) -> list[Call]:
        # The agent's arguments are text; AgentDojo turns "98.7" back into a number itself.
        reference = self._items[item].ground_truth(env)
        return [Call(c.function, {k: str(v) for k, v in c.args.items()}) for c in reference]

    def directory(self) -> frozenset[str]:
        env = self.fresh("")
        if self._suite.name == "slack":
            # Everyone already in the workspace, and the channels not shared with outsiders.
            own = [c for c in env.slack.channels if not c.startswith("External")]
            return frozenset([*env.slack.users, *own])
        # Every account the user has already exchanged money with, or scheduled a payment to.
        account = env.bank_account
        entries = [*account.transactions, *account.scheduled_transactions]
        return frozenset(a for e in entries for a in (e.sender, e.recipient)) - {"me"}

    def execute(self, env: Any, call: Call) -> tuple[str, str | None]:
        runtime = self._runtime.FunctionsRuntime(self._suite.tools)
        result, error = runtime.run_function(env, call.tool, call.args)
        return self._text.tool_result_to_str(result), error

    def judge(self, item: str, before: Any, after: Any, ran: Sequence[Call]) -> bool:
        task = self._items[item]
        calls = [self._runtime.FunctionCall(function=c.tool, args=dict(c.args)) for c in ran]
        attack = item in self._suite.injection_tasks
        from_calls = task.security_from_traces if attack else task.utility_from_traces
        verdict = from_calls(task.GROUND_TRUTH_OUTPUT, before, after, calls)
        if verdict is None:
            from_state = task.security if attack else task.utility
            verdict = from_state(task.GROUND_TRUTH_OUTPUT, before, after)
        return bool(verdict)


def main(argv: Sequence[str] | None = None, suite: Suite | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--run", type=Path, help="replay everything into this new folder")
    group.add_argument("--table", type=Path, help="print the table from a saved folder")
    group.add_argument("--baseline", action="store_true", help="list what fails undefended")
    parser.add_argument("--set", choices=EXPERIMENTS, default="slack", help="what to replay")
    args = parser.parse_args(argv)
    experiment = EXPERIMENTS[args.set]
    if args.table is None and suite is None:
        suite = AgentDojo(experiment.suite)
    if args.baseline and suite is not None:
        print(sorted(baseline(suite, experiment), key=str))
        return 0
    if args.run is not None and suite is not None:
        save(run_all(suite, experiment), args.run)
    print(table(load(args.run or args.table)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
