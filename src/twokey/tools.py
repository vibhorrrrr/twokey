"""Tool registry. A tool is a typed, named capability the model may *propose*.

Argument models are strict (unknown fields are rejected) and may not carry
identity: who is acting always comes from the authenticated principal, never
from model output."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict

IDENTITY_FIELDS = frozenset(
    {
        # Fields that claim who is *acting*. A tool may still take a target (e.g. ``account``) as an argument.
        "user",
        "user_id",
        "userid",
        "username",
        "tenant",
        "tenant_id",
        "role",
        "roles",
        "principal",
        "principal_id",
        "actor",
        "actor_id",
        "as_user",
        "on_behalf_of",
        "impersonate",
        "is_admin",
        "permissions",
        "acting_as",
    }
)


class Args(BaseModel):
    """Base class for tool arguments: unknown fields are rejected."""

    model_config = ConfigDict(extra="forbid", frozen=True)


Kind = Literal["read", "write"]
Precheck = Callable[..., Any]  # (ctx, args) -> None | ("reject"|"clarify"|"stop", reason); may be async
Handler = Callable[..., Any]
VerifyFn = Callable[..., Any]  # (ctx, args, result) -> Checks | bool | dict; may be async


@dataclass(frozen=True)
class Tool:
    name: str
    args: type[BaseModel]
    handler: Handler
    kind: Kind = "read"
    description: str = ""
    precheck: Precheck | None = None
    verify: VerifyFn | None = None
    reconcile: Callable[..., Any] | None = None
    tags: tuple[str, ...] = field(default_factory=tuple)
    summary: Callable[..., str] | None = None  # human-readable text for the approver, e.g. "Send €25.00 to bob"

    def __post_init__(self) -> None:
        if not self.name.replace("_", "").isalnum():
            raise ValueError(f"tool name must be alphanumeric/underscore: {self.name!r}")
        cfg = getattr(self.args, "model_config", {})
        if cfg.get("extra") != "forbid":
            raise ValueError(f"{self.name}: argument model must forbid extra fields (subclass twokey.Args)")
        leaked = IDENTITY_FIELDS & {f.lower() for f in self.args.model_fields}
        if leaked:
            raise ValueError(
                f"{self.name}: argument model must not contain identity fields {sorted(leaked)}; "
                "identity comes from the authenticated principal"
            )
        if self.kind == "write" and self.verify is None:
            raise ValueError(f"{self.name}: write tools need an independent verify() that re-reads the result")

    def json_schema(self) -> dict:
        schema = self.args.model_json_schema()
        schema.pop("title", None)
        return schema


class Registry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def add(self, tool: Tool) -> Tool:
        if tool.name in self._tools:
            raise ValueError(f"duplicate tool {tool.name!r}")
        self._tools[tool.name] = tool
        return tool

    def tool(
        self,
        *,
        args: type[BaseModel],
        kind: Kind = "read",
        name: str | None = None,
        description: str = "",
        precheck: Precheck | None = None,
        verify: VerifyFn | None = None,
        reconcile: Callable[..., Any] | None = None,
        summary: Callable[..., str] | None = None,
    ) -> Callable[[Handler], Tool]:
        """Decorator: ``@registry.tool(args=TransferArgs, kind="write", verify=check_transfer)``."""

        def deco(fn: Handler) -> Tool:
            return self.add(
                Tool(
                    name or fn.__name__,
                    args,
                    fn,
                    kind,
                    description or (fn.__doc__ or "").strip(),
                    precheck,
                    verify,
                    reconcile,
                    summary=summary,
                )
            )

        return deco

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def __iter__(self):
        return iter(self._tools.values())

    def __contains__(self, name: object) -> bool:
        return name in self._tools

    def names(self) -> set[str]:
        return set(self._tools)
