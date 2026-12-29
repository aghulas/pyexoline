"""The EXOsocket name→index mapping (supplied by the operator; never bundled).

``read indexedPoints`` / ``write indexedPoints`` address variables by a numeric network index. The mapping
from variable name to index is **derived from a specific controller/application** (its ControllerWeb
variable list and compiled web bundle): it is site/application data and is never shipped with this library.
Supply it yourself as a ``{name: index}`` mapping, or load one (or several, merged) from JSON files.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping

from .errors import ExosocketError


def merge_name_index(*mappings: Mapping[str, int]) -> dict[str, int]:
    """Merge several ``{name: index}`` mappings into one. Raises :class:`ExosocketError` if a name appears
    in more than one with *different* indices (an inconsistency that must never be resolved silently)."""
    merged: dict[str, int] = {}
    for m in mappings:
        for name, index in m.items():
            if name in merged and merged[name] != int(index):
                raise ExosocketError(
                    f"inconsistent name→index mappings: {name!r} is {merged[name]} and {int(index)}")
            merged[name] = int(index)
    return merged


def load_name_index(*paths: str | Path) -> dict[str, int]:
    """Load and merge one or more JSON ``{name: index}`` files from disk (external, private data)."""
    mappings = []
    for p in paths:
        data = json.loads(Path(p).expanduser().read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ExosocketError(f"name→index file {p}: expected a JSON object {{name: index}}")
        mappings.append({str(k): int(v) for k, v in data.items()})
    return merge_name_index(*mappings)
