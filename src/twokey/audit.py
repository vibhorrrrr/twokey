"""Structured, redacted audit trail of every stage."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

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
    prev_hash: str = ""
    hash: str = ""

    def digest(self) -> str:
        body = {k: v for k, v in asdict(self).items() if k != "hash"}
        return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()


class Trace:
    """Collects events; optional sink (e.g. ``JsonlSink``) persists them."""

    def __init__(self, sink: Callable[[Event], None] | None = None) -> None:
        self.events: list[Event] = []
        self._sink = sink

    def event(self, run_id: str, stage: str, ok: bool, message: str, data: dict | None = None) -> Event:
        prev = self.events[-1].hash if self.events else "0" * 64
        ev = Event(run_id, len(self.events) + 1, stage, ok, message, redact(data or {}), prev_hash=prev)
        ev.hash = ev.digest()
        self.events.append(ev)
        if self._sink:
            self._sink(ev)
        return ev

    def stages(self) -> list[str]:
        return [e.stage for e in self.events]

    def verify(self) -> bool:
        """True if no event was edited, removed or reordered (each event hashes the previous one)."""
        prev = "0" * 64
        for i, e in enumerate(self.events, 1):
            if e.seq != i or e.prev_hash != prev or e.digest() != e.hash:
                return False
            prev = e.hash
        return True


def verify_jsonl(path: str) -> bool:
    """Verify a JsonlSink file's hash chain."""
    prev = "0" * 64
    with open(path, encoding="utf8") as f:
        for i, line in enumerate(f, 1):
            e = Event(**json.loads(line))
            if e.seq != i or e.prev_hash != prev or e.digest() != e.hash:
                return False
            prev = e.hash
    return True


class JsonlSink:
    def __init__(self, path: str) -> None:
        self.path = path

    def __call__(self, ev: Event) -> None:
        with open(self.path, "a", encoding="utf8") as f:
            f.write(json.dumps(asdict(ev), default=str) + "\n")
