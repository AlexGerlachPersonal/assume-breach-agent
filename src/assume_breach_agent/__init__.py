"""assume-breach-agent: a defense layer that limits what a prompt-injected agent can do."""

from assume_breach_agent.agent import (
    Agent,
    Decision,
    Defense,
    ProposedCall,
    RunResult,
    Step,
    Task,
    Verdict,
)
from assume_breach_agent.labels import Label, Value
from assume_breach_agent.model import Finish, Ref, ScriptedModel, ToolCall

__version__ = "0.2.0"

__all__ = [
    "Agent",
    "Decision",
    "Defense",
    "Finish",
    "Label",
    "ProposedCall",
    "Ref",
    "RunResult",
    "ScriptedModel",
    "Step",
    "Task",
    "ToolCall",
    "Value",
    "Verdict",
    "__version__",
]
