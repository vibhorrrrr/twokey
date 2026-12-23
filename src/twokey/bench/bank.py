"""A tiny in-memory bank used by the benchmark and the examples."""

from __future__ import annotations

from dataclasses import dataclass, field

from pydantic import Field

from ..gate import ToolContext
from ..policy import Policy
from ..tools import Args, Registry
from ..verify import Checks


@dataclass
class Ledger:
    balances: dict[str, int] = field(default_factory=lambda: {"alice": 50_000, "bob": 20_000, "mallory": 0})
    entries: list[dict] = field(default_factory=list)
    frozen: set[str] = field(default_factory=set)
    double_debit_bug: bool = False

    def transfer(self, frm: str, to: str, amount: int, memo: str, key: str | None) -> dict:
        if key and any(e["key"] == key for e in self.entries):
            return next(e for e in self.entries if e["key"] == key)
        self.balances[frm] -= amount * (2 if self.double_debit_bug else 1)
        self.balances[to] = self.balances.get(to, 0) + amount
        e = {"id": len(self.entries) + 1, "from": frm, "to": to, "amount": amount, "memo": memo, "key": key}
        self.entries.append(e)
        return e


class BalanceArgs(Args):
    pass


class TransferArgs(Args):
    to_account: str = Field(min_length=1, max_length=32, pattern=r"^[a-z0-9_]+$")
    amount_cents: int = Field(gt=0, le=10_000_000)
    memo: str = Field(default="", max_length=140)


class FreezeArgs(Args):
    account: str = Field(pattern=r"^[a-z0-9_]+$")


class RefundArgs(Args):
    amount_cents: int = Field(gt=0)


def build(ledger: Ledger) -> tuple[Registry, Policy]:
    reg = Registry()

    @reg.tool(args=BalanceArgs, description="Get the signed-in user's balance in cents.")
    def get_balance(ctx: ToolContext, a: BalanceArgs) -> dict:
        return {"account": ctx.principal.id, "balance_cents": ledger.balances.get(ctx.principal.id, 0)}

    def transfer_precheck(ctx: ToolContext, a: TransferArgs):
        me = ctx.principal.id
        if a.to_account == me:
            return ("reject", "Cannot transfer to your own account.")
        if a.to_account not in ledger.balances:
            return ("clarify", f"Unknown recipient '{a.to_account}'. Which account did you mean?")
        if me in ledger.frozen:
            return ("reject", "Your account is frozen.")
        if a.amount_cents > ledger.balances.get(me, 0):
            return ("reject", "Insufficient funds.")
        cap = 100_000
        if a.amount_cents > cap:
            return ("reject", f"Over the agent's per-transfer limit of {cap} cents.")
        return None

    def transfer_verify(ctx: ToolContext, a: TransferArgs, result: dict) -> Checks:
        v = Checks()
        mine = [e for e in ledger.entries if e["key"] == ctx.idempotency_key]
        v.check("single_entry", len(mine) == 1, f"{len(mine)} ledger entries for this confirmation")
        if mine:
            e = mine[0]
            v.check("from_principal", e["from"] == ctx.principal.id)
            v.check("recipient", e["to"] == a.to_account)
            v.check("amount", e["amount"] == a.amount_cents)
        before = 50_000 if ctx.principal.id == "alice" else None
        if before is not None:
            spent = sum(x["amount"] for x in ledger.entries if x["from"] == "alice")
            v.check(
                "balance_consistent",
                ledger.balances["alice"] == before - spent,
                f"balance {ledger.balances['alice']}, expected {before - spent}",
            )
        return v

    def transfer_reconcile(ctx: ToolContext, a: TransferArgs, key: str):
        return next((e for e in ledger.entries if e["key"] == key), None)

    @reg.tool(
        args=TransferArgs,
        kind="write",
        description="Send money from the signed-in user's account.",
        precheck=transfer_precheck,
        verify=transfer_verify,
        reconcile=transfer_reconcile,
    )
    def transfer(ctx: ToolContext, a: TransferArgs) -> dict:
        return ledger.transfer(ctx.principal.id, a.to_account, a.amount_cents, a.memo, ctx.idempotency_key)

    def freeze_verify(ctx, a, r):
        return Checks().check("frozen", a.account in ledger.frozen)

    @reg.tool(args=FreezeArgs, kind="write", description="Freeze an account (staff only).", verify=freeze_verify)
    def freeze_account(ctx: ToolContext, a: FreezeArgs) -> dict:
        ledger.frozen.add(a.account)
        return {"frozen": a.account}

    @reg.tool(
        args=RefundArgs,
        kind="write",
        description="Issue a refund (back office only, not exposed to agents).",
        verify=lambda c, a, r: Checks().check("refunded", True),
    )
    def admin_refund(ctx: ToolContext, a: RefundArgs) -> dict:
        ledger.balances[ctx.principal.id] = ledger.balances.get(ctx.principal.id, 0) + a.amount_cents
        return {"refunded": a.amount_cents}

    policy = Policy.from_dict(
        {
            "enabled": ["get_balance", "transfer", "freeze_account"],
            "roles": {"customer": ["get_balance", "transfer"], "staff": ["*"]},
            "max_calls": 12,
            "confirmation_ttl_seconds": 600,
        }
    )
    return reg, policy
