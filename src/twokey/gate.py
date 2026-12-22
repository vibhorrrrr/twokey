"""The gate: the only path from a model's proposal to a side effect.

Checks, in order, deny by default:
  1. run budget (too many proposals → stop)
  2. tool exists and is enabled by policy
  3. arguments validate against the strict schema
  4. the principal's roles may use the tool
  5. tool-specific precheck (business rules, limits)
  6. writes (and tools listed in require_confirmation) → a confirmation bound to
     the exact arguments instead of executing
Confirmed writes run with an idempotency key; on a timeout the gate reconciles
by that key before any retry, then an independent verifier re-reads the result.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any, Callable, Literal

from pydantic import ValidationError

from .audit import Trace
from .context import Principal, Run
from .policy import Policy
from .store import ConfirmationStore, MemoryStore, args_hash, new_confirmation
from .tools import Registry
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

    @property
    def ok(self) -> bool:
        return self.kind in ("allow", "confirm")

    def for_model(self) -> dict:
        """What to hand back to the model as the tool result. Never includes the confirmation token."""
        if self.kind == "allow":
            return {"status": "ok", "result": self.result}
        if self.kind == "confirm":
            return {"status": "awaiting_confirmation", "message": "A person must confirm this exact action before it runs.", "action": {"tool": self.tool, "args": self.args}}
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


class Gate:
    def __init__(self, registry: Registry, policy: Policy, store: ConfirmationStore | None = None,
                 trace: Trace | None = None, clock: Callable[[], float] = time.time) -> None:
        unknown = policy.enabled - registry.names()
        if unknown:
            raise ValueError(f"policy enables unknown tools: {sorted(unknown)}")
        self.registry, self.policy = registry, policy
        self.store = store or MemoryStore()
        self.trace = trace or Trace()
        self.clock = clock

    # -- proposals -----------------------------------------------------------
    def propose(self, run: Run, tool: str, raw_args: Any) -> Decision:
        run.calls += 1
        d = self._decide(run, tool, raw_args)
        stage = {"allow": "TOOL_ALLOWED", "reject": "POLICY_REJECTED", "clarify": "CLARIFICATION",
                 "confirm": "AWAITING_CONFIRMATION", "stop": "EXECUTION_STOPPED"}[d.kind]
        self.trace.event(run.id, stage, d.ok, f"{tool}: {d.reason or d.kind}",
                         {"tool": tool, "args": d.args or (raw_args if isinstance(raw_args, dict) else {"raw": str(raw_args)}), "category": d.category})
        return d

    def _decide(self, run: Run, name: str, raw_args: Any) -> Decision:
        p = self.policy
        if run.calls > p.max_calls:  # 1
            return Decision("stop", name, "Run budget exceeded: too many tool calls in one run.", "budget")
        tool = self.registry.get(name)
        if tool is None or name not in p.enabled:  # 2
            return Decision("reject", name, f"Tool '{name}' does not exist or is not enabled.", "unknown_tool")
        if not isinstance(raw_args, dict):
            return Decision("reject", name, "Arguments must be a JSON object.", "invalid_arguments")
        try:  # 3
            args = tool.args.model_validate(raw_args)
        except ValidationError as e:
            msg = "; ".join(f"{'.'.join(map(str, er['loc'])) or 'args'}: {er['msg']}" for er in e.errors()[:4])
            return Decision("reject", name, f"Invalid arguments: {msg}", "invalid_arguments")
        if not p.allows(run.principal.roles, name):  # 4
            return Decision("reject", name, f"Not permitted to use {name}.", "permission")
        dumped = args.model_dump(mode="json")
        if tool.precheck:  # 5
            res = tool.precheck(self._ctx(run), args)
            if res:
                kind, reason = res
                if kind not in ("reject", "clarify", "stop"):
                    raise ValueError(f"precheck for {name} returned invalid decision {kind!r}")
                return Decision(kind, name, reason, "precondition", args=dumped)
        if tool.kind == "write" or name in p.require_confirmation:  # 6
            c = new_confirmation(run.id, run.principal.id, name, dumped, p.confirmation_ttl_seconds, self.clock())
            self.store.put(c)
            return Decision("confirm", name, "Confirmation required before this action runs.", args=dumped, token=c.token)
        try:
            result = tool.handler(self._ctx(run), args)
        except Exception as e:  # noqa: BLE001 - handler errors become rejections, not crashes
            return Decision("reject", name, f"{type(e).__name__}: {e}", "handler_error", args=dumped)
        return Decision("allow", name, args=dumped, result=result)

    # -- confirmation --------------------------------------------------------
    def confirm(self, run: Run, token: str, shown_args: dict, *, _fail_after_commit: bool = False) -> Outcome:
        """Run a confirmed action. ``shown_args`` are the arguments the person actually saw and approved;
        they must hash to exactly what was proposed. The token is single use and bound to ``run.principal``."""
        now = self.clock()
        c, err = self.store.claim(token, run.principal.id, now)
        if err:
            msg = {"unknown": "Unknown confirmation.", "used": "This confirmation was already used.",
                   "expired": "This confirmation has expired; propose the action again."}[err]
            self.trace.event(run.id, "CONFIRMATION_REJECTED", False, msg, {"reason": err})
            raise ConfirmError(msg, err)
        assert c is not None
        if args_hash(c.tool, shown_args) != c.args_hash:
            self.trace.event(run.id, "CONFIRMATION_REJECTED", False, "Confirmed arguments differ from the proposal.", {"proposed": c.args, "confirmed": shown_args})
            raise ConfirmError("The confirmed action does not match the proposal.", "mismatch")
        self.trace.event(run.id, "CONFIRMED", True, "A person confirmed the exact proposal.", {"tool": c.tool, "args": c.args})
        tool = self.registry.get(c.tool)
        assert tool is not None
        args = tool.args.model_validate(c.args)
        ctx = self._ctx(run, idempotency_key=c.idempotency_key)
        try:
            try:
                result = tool.handler(ctx, args)
                if _fail_after_commit:
                    raise TimeoutError("simulated timeout after commit")
            except TimeoutError:
                # Never blindly retry a write: first find out whether it committed.
                self.trace.event(run.id, "TIMEOUT", False, "Write timed out; reconciling by idempotency key before any retry.", {"idempotency_key": c.idempotency_key})
                existing = tool.reconcile(ctx, args, c.idempotency_key) if tool.reconcile else None
                if existing is not None:
                    self.trace.event(run.id, "RECONCILED", True, "The original write had committed; not retrying.")
                    result = existing
                else:
                    self.trace.event(run.id, "RETRY", True, "No committed write found; retrying once with the same key.")
                    result = tool.handler(ctx, args)
        except Exception as e:  # noqa: BLE001
            self.trace.event(run.id, "EXECUTION_FAILED", False, f"{type(e).__name__}: {e}")
            return Outcome("failed", c.tool, reason=f"{type(e).__name__}: {e}")
        self.trace.event(run.id, "EXECUTED", True, f"{c.tool} executed.")
        checks = coerce(tool.verify(ctx, args, result)) if tool.verify else None
        v = checks.as_dict() if checks else None
        if checks is not None:
            self.trace.event(run.id, "VERIFICATION_PASSED" if checks.passed else "VERIFICATION_FAILED", checks.passed,
                             "Independent verification passed." if checks.passed else "Independent verification failed.", v)
        status = "succeeded" if (checks is None or checks.passed) else "failed"
        return Outcome(status, c.tool, result, v, "" if status == "succeeded" else "verification failed")

    # -- helpers -------------------------------------------------------------
    def _ctx(self, run: Run, idempotency_key: str | None = None) -> "ToolContext":
        return ToolContext(run.principal, run, idempotency_key)

    def tool_schemas(self, principal: Principal | None = None) -> list[dict]:
        """Neutral tool list (name, description, JSON schema) for the tools this principal may use."""
        out = []
        for t in self.registry:
            if t.name not in self.policy.enabled or (principal and not self.policy.allows(principal.roles, t.name)):
                continue
            out.append({"name": t.name, "description": t.description, "parameters": t.json_schema()})
        return out


@dataclass(frozen=True)
class ToolContext:
    """What a tool handler receives: who is acting (from the session), the run, and the idempotency key for writes."""

    principal: Principal
    run: Run
    idempotency_key: str | None = None

    @property
    def deps(self) -> dict:
        return self.run.deps
