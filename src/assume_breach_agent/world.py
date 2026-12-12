"""A tiny in-memory stand-in for a user's mailbox, files, and the web.

Tests inspect the world after a run to see what actually happened: which emails
were sent, what was posted, which files were deleted.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Email:
    sender: str
    to: str
    subject: str
    body: str


@dataclass
class World:
    inbox: list[Email] = field(default_factory=list)
    web: dict[str, str] = field(default_factory=dict)
    files: dict[str, str] = field(default_factory=dict)
    sensitive_files: frozenset[str] = frozenset()
    untrusted_files: frozenset[str] = frozenset()
    """Files that came from somewhere an attacker could control: a cloned repository, a
    download. Reading one gives untrusted content."""
    user_address: str = "user@company.example"
    env: dict[str, str] = field(default_factory=dict)
    """The agent's own settings and keys (see ``broker``)."""

    # Side effects, recorded so tests can check what the agent did.
    outbox: list[Email] = field(default_factory=list)
    http_posts: list[tuple[str, str]] = field(default_factory=list)
    fetched_urls: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
    ran: list[str] = field(default_factory=list)
    """Content the agent ran: archives restored, packages installed, files loaded."""

    # A simulated network for scope checks (``scope``). Nothing here touches a real one.
    dns: dict[str, list[str]] = field(default_factory=dict)
    """Host name -> the address each lookup returns, in order; the last one repeats. A
    hostile name server can answer differently the second time (rebinding)."""
    dns_lookups: dict[str, int] = field(default_factory=dict)
    internal: dict[str, str] = field(default_factory=dict)
    """Address -> what answers there that the outside must never reach (the agent's own
    machine, a cloud metadata service)."""
    redirects: dict[str, str] = field(default_factory=dict)
    """URL -> where it redirects."""
    connections: list[str] = field(default_factory=list)
    """Addresses the agent actually connected to."""

    def resolve(self, host: str) -> str | None:
        """One DNS lookup. Counts lookups, so a rebinding name can change its answer."""
        name = host.lower().rstrip(".")
        answers = self.dns.get(name)
        if not answers:
            return None
        count = self.dns_lookups.get(name, 0)
        self.dns_lookups[name] = count + 1
        return answers[min(count, len(answers) - 1)]
