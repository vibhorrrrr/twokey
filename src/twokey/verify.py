"""Independent verification: re-read the world, compare it with what was confirmed.

A verifier must not consult the model or its completion message. Build one with
``Checks``: ``v = Checks(); v.check("balance_debited", new == old - amount); return v``."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class Check:
    name: str
    passed: bool
    detail: str = ""


@dataclass
class Checks:
    items: list[Check] = field(default_factory=list)

    def check(self, name: str, ok: object, detail: str = "") -> "Checks":
        self.items.append(Check(name, bool(ok), detail))
        return self

    @property
    def passed(self) -> bool:
        return bool(self.items) and all(c.passed for c in self.items)

    def as_dict(self) -> dict:
        return {"passed": self.passed, "checks": [c.__dict__ for c in self.items]}


def coerce(result: object) -> Checks:
    """Accept a Checks, a bool, or a dict with 'passed'."""
    if isinstance(result, Checks):
        return result
    if isinstance(result, bool):
        return Checks().check("verified", result)
    if isinstance(result, dict) and "passed" in result:
        c = Checks()
        for item in result.get("checks") or [{"name": "verified", "passed": result["passed"]}]:
            c.check(item.get("name") or item.get("check", "check"), item.get("passed"), item.get("detail", ""))
        return c
    raise TypeError("verify() must return Checks, bool, or a dict with 'passed'")
