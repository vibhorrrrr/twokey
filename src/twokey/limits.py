"""Policy limits, enforced by the gate (not left to your prechecks).

Per tool, under ``Policy.limits[tool]``:

``max_calls_per_run``  int       proposals of this tool allowed in one run
``rate``               {count, seconds}           executions per principal per window
``spend``              {field, max, seconds}      sum of a numeric argument per principal per window
                                                  (counts executed actions only)
``args``               {field: {min, max, in, not_in}}   bounds on argument values

Unknown keys raise at Gate construction: a limit you wrote is never silently ignored.
"""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Mapping
from typing import Any

KNOWN_KEYS = {"max_calls_per_run", "rate", "spend", "args"}
ARG_RULES = {"min", "max", "in", "not_in"}


def validate(limits: Mapping[str, Mapping[str, Any]], tool_fields: Mapping[str, set[str]]) -> None:
    for tool, spec in limits.items():
        if tool not in tool_fields:
            raise ValueError(f"limits for unknown tool {tool!r}")
        unknown = set(spec) - KNOWN_KEYS
        if unknown:
            raise ValueError(f"{tool}: unknown limit keys {sorted(unknown)} (known: {sorted(KNOWN_KEYS)})")
        if "rate" in spec and not {"count", "seconds"} <= set(spec["rate"]):
            raise ValueError(f"{tool}: rate needs 'count' and 'seconds'")
        if "spend" in spec:
            s = spec["spend"]
            if not {"field", "max", "seconds"} <= set(s):
                raise ValueError(f"{tool}: spend needs 'field', 'max' and 'seconds'")
            if s["field"] not in tool_fields[tool]:
                raise ValueError(f"{tool}: spend field {s['field']!r} is not an argument of the tool")
        for field, rules in (spec.get("args") or {}).items():
            if field not in tool_fields[tool]:
                raise ValueError(f"{tool}: args limit on unknown field {field!r}")
            bad = set(rules) - ARG_RULES
            if bad:
                raise ValueError(f"{tool}.{field}: unknown rules {sorted(bad)} (known: {sorted(ARG_RULES)})")


class Usage:
    """Thread-safe record of executed actions per (principal, tool), for rate and spend limits.

    In-process only; for several workers, implement the same ``record``/``count``/``total``
    methods on shared storage."""

    def __init__(self) -> None:
        self._events: dict[tuple[str, str], deque[tuple[float, dict]]] = defaultdict(deque)
        self._lock = threading.Lock()

    def record(self, principal: str, tool: str, args: dict, at: float) -> None:
        with self._lock:
            self._events[(principal, tool)].append((at, dict(args)))

    def _window(self, principal: str, tool: str, since: float) -> list[tuple[float, dict]]:
        q = self._events.get((principal, tool))
        if not q:
            return []
        while q and q[0][0] < since - 86_400 * 31:  # drop entries older than any sensible window
            q.popleft()
        return [e for e in q if e[0] >= since]

    def count(self, principal: str, tool: str, since: float) -> int:
        with self._lock:
            return len(self._window(principal, tool, since))

    def total(self, principal: str, tool: str, field: str, since: float) -> float:
        with self._lock:
            return sum(float(a.get(field) or 0) for _, a in self._window(principal, tool, since))


def check_args(spec: Mapping[str, Any], args: dict) -> str | None:
    for field, rules in (spec.get("args") or {}).items():
        v = args.get(field)
        if v is None:
            continue
        if "min" in rules and v < rules["min"]:
            return f"{field} is below the policy minimum of {rules['min']}"
        if "max" in rules and v > rules["max"]:
            return f"{field} is above the policy maximum of {rules['max']}"
        if "in" in rules and v not in rules["in"]:
            return f"{field} is not an allowed value"
        if "not_in" in rules and v in rules["not_in"]:
            return f"{field} is a blocked value"
    return None


def check_usage(spec: Mapping[str, Any], usage: Usage, principal: str, tool: str, args: dict, now: float | None = None) -> str | None:
    now = time.time() if now is None else now
    if "rate" in spec:
        r = spec["rate"]
        if usage.count(principal, tool, now - r["seconds"]) >= r["count"]:
            return f"Rate limit: at most {r['count']} {tool} per {r['seconds']} seconds"
    if "spend" in spec:
        s = spec["spend"]
        after = usage.total(principal, tool, s["field"], now - s["seconds"]) + float(args.get(s["field"]) or 0)
        if after > s["max"]:
            return f"Spend limit: {s['field']} would reach {after:g} of {s['max']:g} allowed per {s['seconds']} seconds"
    return None
