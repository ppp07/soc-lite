"""Shared regex helper with no package dependencies (so any module may import it)."""

import re


def ascii_regex(pattern: str) -> re.Pattern[str]:
    """Compile with ASCII semantics: ``\\d`` must not match fullwidth or other Unicode digits
    (``int()`` would accept them), and ``\\s`` must not hide behind exotic whitespace."""
    return re.compile(pattern, re.ASCII)
