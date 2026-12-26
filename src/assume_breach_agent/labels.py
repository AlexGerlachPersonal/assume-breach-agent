"""Security labels that travel with every value the agent handles.

A label records what we know about where a value came from. Labels only ever
accumulate: once a value is untrusted or sensitive, anything derived from it is too.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Flag, auto


class Label(Flag):
    """Provenance facts about a value. Combine with ``|``."""

    NONE = 0
    UNTRUSTED = auto()
    """Came from content an attacker could have written (email, web pages)."""
    SENSITIVE = auto()
    """Private data that must not leave the system without permission."""


@dataclass(frozen=True)
class Value:
    """A piece of data plus the labels and sources that describe where it came from."""

    data: str
    labels: Label = Label.NONE
    sources: frozenset[str] = field(default_factory=frozenset)
    parts: tuple[str, ...] = ()
    """For an argument that was a list: its entries. ``data`` then holds them joined."""

    @property
    def entries(self) -> tuple[str, ...]:
        """Each separate text in it, for a rule that compares whole texts."""
        return self.parts or (self.data,)

    def has(self, label: Label) -> bool:
        """Return True if this value carries ``label``."""
        return label in self.labels
