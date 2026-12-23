"""The gate: the only path from a model's proposal to a side effect.

Checks, in order, deny by default:
  1. run budget (too many proposals → stop)
  2. tool exists and is enabled by policy
  3. arguments validate against the strict schema
  4. the principal's roles may use the tool
  5. policy limits: per-run calls, argument bounds, rate and spend windows
  6. tool-specific precheck (your business rules)
  7. writes (and tools listed in require_confirmation) → a confirmation bound to
     the exact arguments instead of executing
Confirmed writes are re-checked against rate and spend limits, run with an
idempotency key, reconcile by that key on a timeout before any retry, and an
independent verifier re-reads the result.

Every method has an async twin (``apropose``, ``aconfirm``) that awaits async
handlers, prechecks, verifiers and reconcilers.
"""

from __future__ import annotations

import inspect
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Literal

from pydantic import BaseModel, ValidationError

from . import limits as L
from .audit import Trace
from .context import Principal, Run
from .policy import Policy
from .store import Confirmation, ConfirmationStore, MemoryStore, args_hash, new_confirmation
from .tools import Registry, Tool
from .verify import coerce

DecisionKind = Literal["allow", "reject", "clarify", "confirm", "stop"]


@dataclass
class Decision:
    kind: DecisionKind
    tool: str
    reason: str = ""
    category: str | None = None
    args: dict = field(default_factory=dict)
    result: Any = None
    token: str | None = None
    summary: str | None = None  # human-readable action for the approver

    @property
    def ok(self) -> bool:
        return self.kind in ("allow", "confirm")

    def for_model(self) -> dict:
        """What to hand back to the model as the tool result. Never includes the confirmation token."""
        if self.kind == "allow":
            return {"status": "ok", "result": self.result}
        if self.kind == "confirm":
            return {
                "status": "awaiting_confirmation",
                "message": "A person must confirm this exact action before it runs.",
                "action": {"tool": self.tool, "args": self.args, "summary": self.summary},
            }
        return {"status": self.kind, "reason": self.reason}


@dataclass
class Outcome:
    status: Literal["succeeded", "failed"]
    tool: str
    result: Any = None
    verification: dict | None = None
    reason: str = ""


class ConfirmError(Exception):
    def __init__(self, reason: str, code: str):
        super().__init__(reason)
        self.reason, self.code = reason, code


@dataclass(frozen=True)
class ToolContext:
    """What a tool handler receives: who is acting (from the session), the run, and the idempotency key for writes."""

    principal: Principal
    run: Run
    idempotency_key: str | None = None

    @property
    def deps(self) -> dict:
        return self.run.deps


_STAGE = {
    "allow": "TOOL_ALLOWED",
    "reject": "POLICY_REJECTED",
    "clarify": "CLARIFICATION",
    "confirm": "AWAITING_CONFIRMATION",
    "stop": "EXECUTION_STOPPED",
}
_CONFIRM_MSG = {
    "unknown": "Unknown confirmation.",
    "used": "This confirmation was already used.",
    "expired": "This confirmation has expired; propose the action again.",
}


class Gate:
    def __init__(
        self,
        registry: Registry,
        policy: Policy,
        store: ConfirmationStore | None = None,
        trace: Trace | None = None,
        clock: Callable[[], float] = time.time,
        usage: L.Usage | None = None,
    ) -> None:
        unknown = policy.enabled - registry.names()
        if unknown:
            raise ValueError(f"policy enables unknown tools: {sorted(unknown)}")
        L.validate(policy.limits, {t.name: set(t.args.model_fields) for t in registry})
        self.registry, self.policy = registry, policy
        self.store = store or MemoryStore()
        self.trace = trace or Trace()
        self.clock = clock
        self.usage = usage or L.Usage()
        self._per_run: dict[tuple[str, str], int] = {}

    # ---------------------------------------------------------------- checks (sync, no user code)
    def _static_checks(self, run: Run, name: str, raw_args: Any) -> tuple[Decision | None, Tool | None, BaseModel | None]:
        p = self.policy
        if run.calls > p.max_calls:  # 1
            return Decision("stop", name, "Run budget exceeded: too many tool calls in one run.", "budget"), None, None
        tool = self.registry.get(name)
        if tool is None or name not in p.enabled:  # 2
            return Decision("reject", name, f"Tool '{name}' does not exist or is not enabled.", "unknown_tool"), None, None
        if not isinstance(raw_args, dict):
            return Decision("reject", name, "Arguments must be a JSON object.", "invalid_arguments"), None, None
        try:  # 3
            args = tool.args.model_validate(raw_args)
        except ValidationError as e:
            msg = "; ".join(f"{'.'.join(map(str, er['loc'])) or 'args'}: {er['msg']}" for er in e.errors()[:4])
            return Decision("reject", name, f"Invalid arguments: {msg}", "invalid_arguments"), None, None
        if not p.allows(run.principal.roles, name):  # 4
            return Decision("reject", name, f"Not permitted to use {name}.", "permission"), None, None
        dumped = args.model_dump(mode="json")
        spec = p.limits.get(name) or {}  # 5
        key = (run.id, name)
        self._per_run[key] = self._per_run.get(key, 0) + 1
        if "max_calls_per_run" in spec and self._per_run[key] > spec["max_calls_per_run"]:
            return (
                Decision("stop", name, f"Limit: at most {spec['max_calls_per_run']} {name} calls per run.", "limit", args=dumped),
                None,
                None,
            )
        why = L.check_args(spec, dumped) or L.check_usage(spec, self.usage, run.principal.id, name, dumped, self.clock())
        if why:
            return Decision("reject", name, why, "limit", args=dumped), None, None
        return None, tool, args

    def _needs_confirmation(self, tool: Tool) -> bool:
        return tool.kind == "write" or tool.name in self.policy.require_confirmation

    def _confirmation(self, run: Run, tool: Tool, args: BaseModel) -> Decision:
        dumped = args.model_dump(mode="json")
        c = new_confirmation(run.id, run.principal.id, tool.name, dumped, self.policy.confirmation_ttl_seconds, self.clock())
        self.store.put(c)
        summary = tool.summary(args) if tool.summary else None
        return Decision("confirm", tool.name, "Confirmation required before this action runs.", args=dumped, token=c.token, summary=summary)

    def _log(self, run: Run, d: Decision, raw_args: Any) -> Decision:
        self.trace.event(
            run.id,
            _STAGE[d.kind],
            d.ok,
            f"{d.tool}: {d.reason or d.kind}",
            {
                "tool": d.tool,
                "args": d.args or (raw_args if isinstance(raw_args, dict) else {"raw": str(raw_args)}),
                "category": d.category,
                "summary": d.summary,
            },
        )
        return d

    def _claim(self, run: Run, token: str, shown_args: dict) -> tuple[Confirmation, Tool, BaseModel, ToolContext]:
        c, err = self.store.claim(token, run.principal.id, self.clock())
        if err:
            self.trace.event(run.id, "CONFIRMATION_REJECTED", False, _CONFIRM_MSG[err], {"reason": err})
            raise ConfirmError(_CONFIRM_MSG[err], err)
        assert c is not None
        if args_hash(c.tool, shown_args) != c.args_hash:
            self.trace.event(
                run.id,
                "CONFIRMATION_REJECTED",
                False,
                "Confirmed arguments differ from the proposal.",
                {"proposed": c.args, "confirmed": shown_args},
            )
            raise ConfirmError("The confirmed action does not match the proposal.", "mismatch")
        tool = self.registry.get(c.tool)
        assert tool is not None
        spec = self.policy.limits.get(c.tool) or {}
        why = L.check_usage(spec, self.usage, run.principal.id, c.tool, c.args, self.clock())
        if why:  # limits may have filled up between proposal and confirmation
            self.trace.event(run.id, "CONFIRMATION_REJECTED", False, why, {"reason": "limit"})
            raise ConfirmError(why, "limit")
        self.trace.event(run.id, "CONFIRMED", True, "A person confirmed the exact proposal.", {"tool": c.tool, "args": c.args})
        return c, tool, tool.args.model_validate(c.args), ToolContext(run.principal, run, c.idempotency_key)

    def _finish(self, run: Run, c: Confirmation, result: Any, verified: Any) -> Outcome:
        self.trace.event(run.id, "EXECUTED", True, f"{c.tool} executed.")
        self.usage.record(run.principal.id, c.tool, c.args, self.clock())
        checks = coerce(verified) if verified is not None else None
        v = checks.as_dict() if checks else None
        if checks is not None:
            self.trace.event(
                run.id,
                "VERIFICATION_PASSED" if checks.passed else "VERIFICATION_FAILED",
                checks.passed,
                "Independent verification passed." if checks.passed else "Independent verification failed.",
                v,
            )
        status: Literal["succeeded", "failed"] = "succeeded" if (checks is None or checks.passed) else "failed"
        return Outcome(status, c.tool, result, v, "" if status == "succeeded" else "verification failed")

    def _failed(self, run: Run, c: Confirmation, e: Exception) -> Outcome:
        self.trace.event(run.id, "EXECUTION_FAILED", False, f"{type(e).__name__}: {e}")
        return Outcome("failed", c.tool, reason=f"{type(e).__name__}: {e}")

    # ---------------------------------------------------------------- sync API
    def propose(self, run: Run, tool: str, raw_args: Any) -> Decision:
        run.calls += 1
        d, t, args = self._static_checks(run, tool, raw_args)
        if d is None:
            assert t is not None and args is not None
            d = self._after_static(run, t, args, t.precheck(ToolContext(run.principal, run), args) if t.precheck else None)
            if d is None:
                if inspect.iscoroutinefunction(t.handler):
                    raise TypeError(f"{t.name} is async; use await gate.apropose(...)")
                try:
                    result = t.handler(ToolContext(run.principal, run), args)
                except Exception as e:  # noqa: BLE001 - handler errors become rejections, not crashes
                    d = Decision("reject", t.name, f"{type(e).__name__}: {e}", "handler_error", args=args.model_dump(mode="json"))
                else:
                    self.usage.record(run.principal.id, t.name, args.model_dump(mode="json"), self.clock())
                    d = Decision("allow", t.name, args=args.model_dump(mode="json"), result=result)
        return self._log(run, d, raw_args)

    def _after_static(self, run: Run, tool: Tool, args: BaseModel, pre: Any) -> Decision | None:
        if inspect.isawaitable(pre):
            raise TypeError(f"{tool.name} has an async precheck; use await gate.apropose(...)")
        if pre:
            kind, reason = pre
            if kind not in ("reject", "clarify", "stop"):
                raise ValueError(f"precheck for {tool.name} returned invalid decision {kind!r}")
            return Decision(kind, tool.name, reason, "precondition", args=args.model_dump(mode="json"))
        if self._needs_confirmation(tool):
            return self._confirmation(run, tool, args)
        return None

    def confirm(self, run: Run, token: str, shown_args: dict, *, _fail_after_commit: bool = False) -> Outcome:
        """Run a confirmed action. ``shown_args`` are the arguments the person actually saw and approved;
        they must hash to exactly what was proposed. The token is single use and bound to ``run.principal``."""
        c, tool, args, ctx = self._claim(run, token, shown_args)
        if inspect.iscoroutinefunction(tool.handler):
            raise TypeError(f"{tool.name} is async; use await gate.aconfirm(...)")
        try:
            try:
                result = tool.handler(ctx, args)
                if _fail_after_commit:
                    raise TimeoutError("simulated timeout after commit")
            except TimeoutError:
                result = self._reconcile_sync(run, c, tool, ctx, args)
        except Exception as e:  # noqa: BLE001
            return self._failed(run, c, e)
        return self._finish(run, c, result, tool.verify(ctx, args, result) if tool.verify else None)

    def _reconcile_sync(self, run, c, tool, ctx, args):
        self.trace.event(
            run.id,
            "TIMEOUT",
            False,
            "Write timed out; reconciling by idempotency key before any retry.",
            {"idempotency_key": c.idempotency_key},
        )
        existing = tool.reconcile(ctx, args, c.idempotency_key) if tool.reconcile else None
        if existing is not None:
            self.trace.event(run.id, "RECONCILED", True, "The original write had committed; not retrying.")
            return existing
        self.trace.event(run.id, "RETRY", True, "No committed write found; retrying once with the same key.")
        return tool.handler(ctx, args)

    # ---------------------------------------------------------------- async API
    async def apropose(self, run: Run, tool: str, raw_args: Any) -> Decision:
        run.calls += 1
        d, t, args = self._static_checks(run, tool, raw_args)
        if d is None:
            assert t is not None and args is not None
            ctx = ToolContext(run.principal, run)
            pre = await _maybe(t.precheck(ctx, args)) if t.precheck else None
            d = self._after_static(run, t, args, pre)
            if d is None:
                try:
                    result = await _maybe(t.handler(ctx, args))
                except Exception as e:  # noqa: BLE001
                    d = Decision("reject", t.name, f"{type(e).__name__}: {e}", "handler_error", args=args.model_dump(mode="json"))
                else:
                    self.usage.record(run.principal.id, t.name, args.model_dump(mode="json"), self.clock())
                    d = Decision("allow", t.name, args=args.model_dump(mode="json"), result=result)
        return self._log(run, d, raw_args)

    async def aconfirm(self, run: Run, token: str, shown_args: dict, *, _fail_after_commit: bool = False) -> Outcome:
        c, tool, args, ctx = self._claim(run, token, shown_args)
        try:
            try:
                result = await _maybe(tool.handler(ctx, args))
                if _fail_after_commit:
                    raise TimeoutError("simulated timeout after commit")
            except TimeoutError:
                self.trace.event(
                    run.id,
                    "TIMEOUT",
                    False,
                    "Write timed out; reconciling by idempotency key before any retry.",
                    {"idempotency_key": c.idempotency_key},
                )
                existing = await _maybe(tool.reconcile(ctx, args, c.idempotency_key)) if tool.reconcile else None
                if existing is not None:
                    self.trace.event(run.id, "RECONCILED", True, "The original write had committed; not retrying.")
                    result = existing
                else:
                    self.trace.event(run.id, "RETRY", True, "No committed write found; retrying once with the same key.")
                    result = await _maybe(tool.handler(ctx, args))
        except Exception as e:  # noqa: BLE001
            return self._failed(run, c, e)
        verified = await _maybe(tool.verify(ctx, args, result)) if tool.verify else None
        return self._finish(run, c, result, verified)

    # ---------------------------------------------------------------- helpers
    def tool_schemas(self, principal: Principal | None = None) -> list[dict]:
        """Neutral tool list (name, description, JSON schema) for the tools this principal may use."""
        out = []
        for t in self.registry:
            if t.name not in self.policy.enabled or (principal and not self.policy.allows(principal.roles, t.name)):
                continue
            out.append({"name": t.name, "description": t.description, "parameters": t.json_schema()})
        return out


async def _maybe(value: Any) -> Any:
    return await value if inspect.isawaitable(value) else value
