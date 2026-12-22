"""Who is acting, and the state of one agent run."""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Principal:
    """The authenticated identity. Comes from your session, never from the model."""

    id: str
    roles: frozenset[str] = frozenset()
    tenant: str | None = None
    attrs: dict[str, Any] = field(default_factory=dict, hash=False, compare=False)

    def __post_init__(self) -> None:
        if not isinstance(self.roles, frozenset):
            object.__setattr__(self, "roles", frozenset(self.roles))


@dataclass
class Run:
    """One agent run: counts proposals against the policy's budget."""

    principal: Principal
    id: str = field(default_factory=lambda: secrets.token_hex(8))
    calls: int = 0
    deps: dict[str, Any] = field(default_factory=dict)  # your app's handles (db, clients), passed to tools
