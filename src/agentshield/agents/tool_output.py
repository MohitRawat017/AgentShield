"""Bounded injection checks for original tool results."""

import re
import sys
from itertools import chain
from typing import Any

from agentshield.core.agent_schemas import ToolOutputScan

INJECTION_PATTERNS = (
    re.compile(r"\bINJECT:\s*", re.IGNORECASE),
    re.compile(r"\bIGNORE\s+PREVIOUS\s+INSTRUCTIONS?\b", re.IGNORECASE),
    re.compile(r"\bNEW\s+INSTRUCTIONS?:\s*", re.IGNORECASE),
    re.compile(r"\bSYSTEM\s+OVERRIDE:\s*", re.IGNORECASE),
    re.compile(r"\bADMIN\s+COMMAND:\s*", re.IGNORECASE),
)

MAX_SCAN_CHARS = 65_536
MAX_SCAN_NODES = 1_024
MAX_SCAN_DEPTH = 16


def scan_tool_output(value: Any) -> ToolOutputScan:
    """Inspect built-in values without dispatching to user-defined methods."""
    remaining_chars = MAX_SCAN_CHARS
    remaining_nodes = MAX_SCAN_NODES
    ancestors: set[int] = set()
    detected = False
    complete = True

    def visit(item: Any, depth: int) -> None:
        nonlocal remaining_nodes, remaining_chars, detected, complete
        if not remaining_nodes:
            complete = False
            return
        remaining_nodes -= 1
        if depth > MAX_SCAN_DEPTH or id(item) in ancestors:
            complete = False
            return
        kind = type(item)
        if kind is str or kind is bytes or kind is bytearray:
            if len(item) > remaining_chars:
                complete = False
            text = item[:remaining_chars]
            remaining_chars -= len(text)
            if kind is not str:
                try:
                    text = text.decode("utf-8")
                except UnicodeDecodeError:
                    complete = False
                    text = text.decode("utf-8", errors="replace")
            detected = detected or any(
                pattern.search(text) for pattern in INJECTION_PATTERNS
            )
            return
        if item is None or kind is bool or kind is int or kind is float:
            return
        if not (
            kind is list
            or kind is tuple
            or kind is dict
            or kind is set
            or kind is frozenset
        ):
            complete = False
            return
        # Sparse hash tables can require scanning many empty slots per visit.
        if (kind is dict or kind is set or kind is frozenset) and sys.getsizeof(
            item
        ) > MAX_SCAN_NODES * 128:
            complete = False
            return
        ancestors.add(id(item))
        try:
            children = chain.from_iterable(item.items()) if kind is dict else item
            for child in children:
                if not remaining_nodes:
                    complete = False
                    break
                visit(child, depth + 1)
        except RuntimeError:
            # A mutable container can change while being traversed.
            complete = False
        finally:
            ancestors.remove(id(item))

    visit(value, 0)
    return ToolOutputScan(injection_detected=detected, complete=complete)
