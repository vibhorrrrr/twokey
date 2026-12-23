import asyncio
import sqlite3

import pytest
from pydantic import Field

from twokey import Args, Checks, ConfirmError, Gate, JsonlSink, Policy, Principal, Registry, Run, SQLiteStore, Trace, verify_jsonl
from twokey.store import token_hash

ALICE = Principal("alice", {"customer"})


class Clock:
    def __init__(self):
        self.t = 1_000.0

    def __call__(self):
        return self.t


class PayArgs(Args):
    to: str = Field(pattern=r"^[a-z]+$")
    amount: int = Field(gt=0)


def make(limits=None, clock=None, **kw):
    reg, sent = Registry(), []

    @reg.tool(
        args=PayArgs,
        kind="write",
        verify=lambda c, a, r: Checks().check("sent", sent[-1] == (a.to, a.amount)),
        summary=lambda a: f"Send {a.amount / 100:.2f} EUR to {a.to}",
    )
    def pay(ctx, a):
        sent.append((a.to, a.amount))
        return {"ok": True}

    class Q(Args):
        pass

    @reg.tool(args=Q)
    def ping(ctx, a):
        return "pong"

    pol = Policy.from_dict({"enabled": ["pay", "ping"], "roles": {"customer": ["*"]}, "max_calls": 50, "limits": limits or {}})
    return Gate(reg, pol, clock=clock or Clock(), **kw), sent


def approve(g, run, to="bob", amount=100):
    d = g.propose(run, "pay", {"to": to, "amount": amount})
    return d, (g.confirm(run, d.token, d.args) if d.kind == "confirm" else None)


# ---- limits -------------------------------------------------------------
def test_unknown_limit_keys_fail_loudly():
    with pytest.raises(ValueError, match="unknown limit keys"):
        make({"pay": {"max_amount": 5}})
    with pytest.raises(ValueError, match="unknown field"):
        make({"pay": {"args": {"nope": {"max": 1}}}})
    with pytest.raises(ValueError, match="unknown rules"):
        make({"pay": {"args": {"amount": {"maximum": 1}}}})
    with pytest.raises(ValueError, match="unknown tool"):
        make({"ghost": {"rate": {"count": 1, "seconds": 1}}})


def test_arg_bounds():
    g, _ = make({"pay": {"args": {"amount": {"max": 500}, "to": {"not_in": ["mallory"]}}}})
    run = Run(ALICE)
    assert g.propose(run, "pay", {"to": "bob", "amount": 501}).reason.startswith("amount is above")
    assert "blocked value" in g.propose(run, "pay", {"to": "mallory", "amount": 5}).reason
    assert g.propose(run, "pay", {"to": "bob", "amount": 500}).kind == "confirm"


def test_allowlist():
    g, _ = make({"pay": {"args": {"to": {"in": ["bob", "carol"]}}}})
    assert g.propose(Run(ALICE), "pay", {"to": "dave", "amount": 5}).kind == "reject"


def test_max_calls_per_run():
    g, _ = make({"ping": {"max_calls_per_run": 2}})
    run = Run(ALICE)
    assert [g.propose(run, "ping", {}).kind for _ in range(3)] == ["allow", "allow", "stop"]
    assert g.propose(Run(ALICE), "ping", {}).kind == "allow"  # a new run starts fresh


def test_rate_limit_window():
    clock = Clock()
    g, _ = make({"pay": {"rate": {"count": 2, "seconds": 3600}}}, clock=clock)
    for _ in range(2):
        assert approve(g, Run(ALICE))[1].status == "succeeded"
    assert g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 1}).reason.startswith("Rate limit")
    clock.t += 3601
    assert g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 1}).kind == "confirm"


def test_spend_cap_across_runs_counts_only_executed():
    g, _ = make({"pay": {"spend": {"field": "amount", "max": 1000, "seconds": 86400}}})
    g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 900})  # proposed, never confirmed: does not count
    assert approve(g, Run(ALICE), amount=600)[1].status == "succeeded"
    d = g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 500})
    assert d.kind == "reject" and d.reason.startswith("Spend limit")
    assert g.propose(Run(Principal("bob", {"customer"})), "pay", {"to": "carol", "amount": 900}).kind == "confirm"  # per principal


def test_limits_rechecked_at_confirmation():
    g, sent = make({"pay": {"spend": {"field": "amount", "max": 1000, "seconds": 86400}}})
    r1, r2 = Run(ALICE), Run(ALICE)
    d1 = g.propose(r1, "pay", {"to": "bob", "amount": 700})
    d2 = g.propose(r2, "pay", {"to": "bob", "amount": 700})  # both fit when proposed
    g.confirm(r1, d1.token, d1.args)
    with pytest.raises(ConfirmError) as e:
        g.confirm(r2, d2.token, d2.args)
    assert e.value.code == "limit" and sent == [("bob", 700)]


# ---- token hashing ----------------------------------------------------
def test_tokens_are_hashed_at_rest(tmp_path):
    db = tmp_path / "tk.db"
    g, _ = make(store=SQLiteStore(str(db)))
    d = g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 5})
    rows = sqlite3.connect(db).execute("SELECT token_hash FROM twokey_confirmations_v2").fetchall()
    assert rows == [(token_hash(d.token),)] and d.token not in str(rows)
    g2, _ = make()
    d2 = g2.propose(Run(ALICE), "pay", {"to": "bob", "amount": 5})
    assert d2.token not in g2.store._d and token_hash(d2.token) in g2.store._d


# ---- audit chain -------------------------------------------------------
def test_audit_chain_detects_tampering(tmp_path):
    path = tmp_path / "audit.jsonl"
    g, _ = make(trace=Trace(sink=JsonlSink(str(path))))
    approve(g, Run(ALICE))
    assert g.trace.verify() and verify_jsonl(str(path))
    g.trace.events[1].message = "nothing to see here"
    assert not g.trace.verify()
    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0]] + lines[2:]) + "\n")  # delete an event
    assert not verify_jsonl(str(path))


# ---- summaries ---------------------------------------------------------
def test_summary_reaches_approver_and_model():
    g, _ = make()
    d = g.propose(Run(ALICE), "pay", {"to": "bob", "amount": 2500})
    assert d.summary == "Send 25.00 EUR to bob"
    assert d.for_model()["action"]["summary"] == "Send 25.00 EUR to bob" and "token" not in str(d.for_model())


# ---- async ---------------------------------------------------------------
def test_async_gate_end_to_end():
    reg, ledger = Registry(), []

    async def averify(ctx, a, r):
        await asyncio.sleep(0)
        return Checks().check("written", ledger == [a.amount])

    async def aprecheck(ctx, a):
        await asyncio.sleep(0)
        return ("reject", "too big") if a.amount > 1000 else None

    @reg.tool(args=PayArgs, kind="write", verify=averify, precheck=aprecheck)
    async def pay(ctx, a):
        await asyncio.sleep(0)
        ledger.append(a.amount)
        return {"ok": True}

    g = Gate(reg, Policy.from_dict({"enabled": ["pay"], "roles": {"customer": ["pay"]}}))

    async def main():
        run = Run(ALICE)
        assert (await g.apropose(run, "pay", {"to": "bob", "amount": 5000})).reason == "too big"
        d = await g.apropose(run, "pay", {"to": "bob", "amount": 50})
        out = await g.aconfirm(run, d.token, d.args)
        assert out.status == "succeeded" and ledger == [50]
        with pytest.raises(TypeError, match="apropose"):
            g.propose(run, "pay", {"to": "bob", "amount": 5})

    asyncio.run(main())


def test_async_timeout_reconciles():
    reg, ledger = Registry(), {}

    async def recon(ctx, a, key):
        return ledger.get(key)

    @reg.tool(args=PayArgs, kind="write", verify=lambda c, a, r: Checks().check("one", len(ledger) == 1), reconcile=recon)
    async def pay(ctx, a):
        ledger.setdefault(ctx.idempotency_key, a.amount)
        return ledger[ctx.idempotency_key]

    g = Gate(reg, Policy.from_dict({"enabled": ["pay"], "roles": {"customer": ["pay"]}}))

    async def main():
        run = Run(ALICE)
        d = await g.apropose(run, "pay", {"to": "bob", "amount": 50})
        out = await g.aconfirm(run, d.token, d.args, _fail_after_commit=True)
        assert out.status == "succeeded" and len(ledger) == 1 and "RECONCILED" in g.trace.stages()

    asyncio.run(main())
