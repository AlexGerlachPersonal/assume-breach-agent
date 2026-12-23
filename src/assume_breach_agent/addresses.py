"""Finding web addresses in text, so taint tracking can tell known ones from new ones.

A program that shows a message often turns ``www.site.example`` into a link even without
``https://``, so anything shaped like a host name counts as an address here. That is broad on
purpose: a false match (``report.txt``) only refuses a tainted message, never leaks one.

Not covered: an address spelled out for a human ("evil dot example"), split over two lines, or
hidden behind a shortener that is itself known. Plain email addresses are not web addresses.
"""

from __future__ import annotations

import re
import unicodedata

_CANDIDATE = re.compile(r"[^\s<>\"'`{}\[\]|]+")
_SCHEME = re.compile(r"(?:[a-z][a-z0-9+.-]*:)?//+", re.IGNORECASE)
_EMAIL = re.compile(r"[^\s@/:]+@[\w-]+(?:\.[\w-]+)+")
_DOTTED = re.compile(r"[\w-]+(?:\.[\w-]+)*")
_LAST_LABEL = re.compile(r"[^\W\d_][\w-]+")
_TRAILING = ".!?:*_~(),;"
_DOTS = str.maketrans({"\u3002": ".", "\uff0e": ".", "\uff61": ".", "\\": "/"})


def _plain(text: str) -> str:
    """The text as a browser would read an address in it: look-alike dots and full-width
    letters made plain, backslashes turned round, invisible characters dropped."""
    text = unicodedata.normalize("NFKC", text.translate(_DOTS)).translate(_DOTS)
    return "".join(char for char in text if unicodedata.category(char) != "Cf")


def canonical(address: str) -> str:
    """One spelling per address: no scheme, lower-case host, no trailing dot or bare slash.
    The path, query and fragment are kept: they can carry data."""
    rest = _plain(address).strip()
    scheme = _SCHEME.match(rest)
    rest = rest[scheme.end() :] if scheme else rest
    cut = re.search(r"[/?#]", rest)
    host, tail = (rest[: cut.start()], rest[cut.start() :]) if cut else (rest, "")
    return host.lower().rstrip(".") + ("" if tail == "/" else tail)


def _host_start(word: str) -> int | None:
    """Where the first thing shaped like a host name starts. Looks at each run of dotted labels
    once: a pattern that could start anywhere would let a long hostile word stall the check."""
    for run in _DOTTED.finditer(word):
        labels = run.group().split(".")
        user_info = word[run.end() : run.end() + 1] == "@"
        if len(labels) > 1 and _LAST_LABEL.fullmatch(labels[-1]) and not user_info:
            return run.start()
    return None


def addresses_in(text: str) -> frozenset[str]:
    """Every web address in ``text``, in canonical form."""
    found: set[str] = set()
    for match in _CANDIDATE.finditer(_plain(text)):
        word = match.group().rstrip(_TRAILING)
        slashes = word.find("//")
        if slashes >= 0:
            found.add(canonical(word[slashes:]))
        elif _EMAIL.fullmatch(word):
            continue
        # A host name in front of the "//" is an address too, with the rest as its path.
        start = _host_start(word)
        if start is not None and (slashes < 0 or start < slashes):
            found.add(canonical(word[start:]))
    found.discard("")
    return frozenset(found)
