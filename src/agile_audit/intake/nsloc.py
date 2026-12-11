"""Normalised source lines of code (nSLOC) for Solidity.

Counts lines that still hold code once comments and blank lines are removed. Tier size caps
are measured in nSLOC, so this must be deterministic and cheap.
"""

from __future__ import annotations

import re

_PRAGMA_RE = re.compile(r"^\s*pragma\s+solidity\s+([^;]+);", re.MULTILINE)


def strip_comments(source: str) -> str:
    """Remove // and /* */ comments, keeping newlines and string literals intact."""
    out: list[str] = []
    i, n = 0, len(source)
    while i < n:
        c = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if c in "\"'":
            j = i + 1
            while j < n and source[j] != c:
                if source[j] == "\\":
                    j += 1
                elif source[j] == "\n":
                    break
                j += 1
            out.append(source[i : j + 1])
            i = j + 1
        elif c == "/" and nxt == "/":
            j = source.find("\n", i)
            i = n if j == -1 else j
        elif c == "/" and nxt == "*":
            j = source.find("*/", i + 2)
            end = n if j == -1 else j + 2
            out.append("\n" * source.count("\n", i, end))
            i = end
        else:
            out.append(c)
            i += 1
    return "".join(out)


def count_nsloc(source: str) -> int:
    return sum(1 for line in strip_comments(source).splitlines() if line.strip())


def solc_pragmas(source: str) -> list[str]:
    return [m.strip() for m in _PRAGMA_RE.findall(strip_comments(source))]
