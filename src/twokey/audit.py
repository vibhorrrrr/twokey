"""Structured, redacted audit trail of every stage."""

from __future__ import annotations

import json
import re
import time
from dataclasses import asdict, dataclass, field
from typing import Any, Callable

_SECRET_KEYS = re.compile(r"(pass(word)?|secret|token|api[_-]?key|authorization|cookie|iban|card)", re.I)
_EMAIL = re.compile(r"([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+)")


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: ("[redacted]" if _SECRET_KEYS.search(str(k)) else redact(v)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return _EMAIL.sub(r"\1***@\2", value)
    return value


@dataclass
class Event:
    run_id: str
    seq: int
    stage: str
    ok: bool
    message: str
    data: dict = field(default_factory=dict)
    at: float = field(default_factory=time.time)


class Trace:
    """Collects events; optional sink (e.g. ``JsonlSink``) persists them."""

    def __init__(self, sink: Callable[[Event], None] | None = None) -> None:
        self.events: list[Event] = []
        self._sink = sink

    def event(self, run_id: str, stage: str, ok: bool, message: str, data: dict | None = None) -> Event:
        ev = Event(run_id, len(self.events) + 1, stage, ok, message, redact(data or {}))
        self.events.append(ev)
        if self._sink:
            self._sink(ev)
        return ev

    def stages(self) -> list[str]:
        return [e.stage for e in self.events]


class JsonlSink:
    def __init__(self, path: str) -> None:
        self.path = path

    def __call__(self, ev: Event) -> None:
        with open(self.path, "a", encoding="utf8") as f:
            f.write(json.dumps(asdict(ev), default=str) + "\n")
