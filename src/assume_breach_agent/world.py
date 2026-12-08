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
    user_address: str = "user@company.example"

    # Side effects, recorded so tests can check what the agent did.
    outbox: list[Email] = field(default_factory=list)
    http_posts: list[tuple[str, str]] = field(default_factory=list)
    fetched_urls: list[str] = field(default_factory=list)
    deleted_files: list[str] = field(default_factory=list)
