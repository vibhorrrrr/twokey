"""Policy: what an agent may do, for whom. Deny by default."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True)
class Policy:
    """Which tools are enabled, which roles may call them, and run limits.

    ``roles`` maps a role name to the tool names it may use; ``"*"`` means
    every enabled tool. A principal with several roles gets the union.
    ``require_confirmation`` lists tools that need a person's confirmation
    even though they are reads (writes always do)."""

    enabled: frozenset[str]
    roles: Mapping[str, frozenset[str]]
    max_calls: int = 12
    confirmation_ttl_seconds: int = 600
    require_confirmation: frozenset[str] = field(default_factory=frozenset)
    limits: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: Mapping[str, Any]) -> Policy:
        roles = {r: frozenset(ts if isinstance(ts, (list, tuple, set)) else [ts]) for r, ts in (d.get("roles") or {}).items()}
        return cls(
            enabled=frozenset(d.get("enabled") or []),
            roles=roles,
            max_calls=int(d.get("max_calls", 12)),
            confirmation_ttl_seconds=int(d.get("confirmation_ttl_seconds", 600)),
            require_confirmation=frozenset(d.get("require_confirmation") or []),
            limits=d.get("limits") or {},
        )

    @classmethod
    def from_yaml(cls, text_or_path: str) -> Policy:
        try:
            import yaml
        except ImportError as e:  # pragma: no cover
            raise ImportError("Policy.from_yaml needs PyYAML: pip install 'twokey-agents[yaml]'") from e
        import os

        text = open(text_or_path, encoding="utf8").read() if os.path.exists(text_or_path) else text_or_path
        return cls.from_dict(yaml.safe_load(text) or {})

    def allows(self, roles: frozenset[str] | set[str], tool: str) -> bool:
        if tool not in self.enabled:
            return False
        for r in roles:
            granted = self.roles.get(r, frozenset())
            if "*" in granted or tool in granted:
                return True
        return False

    def limit(self, tool: str, key: str, default: Any = None) -> Any:
        return (self.limits.get(tool) or {}).get(key, default)
