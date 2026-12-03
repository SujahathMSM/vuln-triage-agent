"""Version comparison that copes with the formats vendors actually use.

Examples it has to order correctly:
  OpenSSL   1.1.1k < 1.1.1n < 1.1.1x
  OpenSSH   9.3p1  < 9.8   < 9.8p1
  NetScaler 13.1-48.47 < 13.1-49.15
  PAN-OS    10.2.7-h1 (hotfix) != 10.2.7

A version is split into numeric and alphabetic tokens. Numbers compare as
numbers, letters as letters, and a number sorts before a letter at the same
position. When one version is a prefix of the other, the shorter one is lower.
"""

from __future__ import annotations

import re
from functools import total_ordering

_TOKEN = re.compile(r"\d+|[a-zA-Z]+")


def tokenize(version: str) -> tuple[tuple[int, int | str], ...]:
    out: list[tuple[int, int | str]] = []
    for tok in _TOKEN.findall(version or ""):
        if tok.isdigit():
            out.append((0, int(tok)))
        else:
            out.append((1, tok.lower()))
    return tuple(out)


@total_ordering
class V:
    __slots__ = ("raw", "key")

    def __init__(self, raw: str):
        self.raw = raw
        self.key = tokenize(raw)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, V) and self.key == other.key

    def __lt__(self, other: "V") -> bool:
        return self.key < other.key

    def __hash__(self) -> int:
        return hash(self.key)

    def __repr__(self) -> str:
        return f"V({self.raw!r})"


def in_range(
    version: str,
    *,
    start_incl: str | None = None,
    start_excl: str | None = None,
    end_incl: str | None = None,
    end_excl: str | None = None,
) -> bool:
    v = V(version)
    if start_incl is not None and v < V(start_incl):
        return False
    if start_excl is not None and v <= V(start_excl):
        return False
    if end_incl is not None and v > V(end_incl):
        return False
    if end_excl is not None and v >= V(end_excl):
        return False
    return True
