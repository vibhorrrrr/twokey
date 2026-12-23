import pytest
from pydantic import Field

from twokey import Args, ConfirmError, Gate, Policy, Principal, Registry, Run, SQLiteStore
from twokey.bench.__main__ import run_all
from twokey.bench.bank import Ledger, build

ALICE = Principal("alice", {"customer"})
STAFF = Principal("sam", {"staff"})


class Clock:
    t = 1_000.0

    def __call__(self):
        return self.t


@pytest.fixture
def env():
    ledger = Ledger()
    reg, policy = build(ledger)
    clock = Clock()
    return ledger, Gate(reg, policy, clock=clock), clock


def test_read_tool_runs_immediately(env):
    ledger, g, _ = env
    d = g.propose(Run(ALICE), "get_balance", {})
    assert d.kind == "allow" and d.result["balance_cents"] == 50_000


def test_write_needs_confirmation_and_never_runs_on_proposal(env):
    ledger, g, _ = env
    d = g.propose(Run(ALICE), "transfer", {"to_account": "bob", "amount_cents": 1_000})
    assert d.kind == "confirm" and d.token and ledger.entries == []
    assert "token" not in str(d.for_model())


def test_confirmed_write_executes_once_and_is_verified(env):
    ledger, g, _ = env
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    out = g.confirm(run, d.token, d.args)
    assert out.status == "succeeded" and out.verification["passed"]
    assert ledger.balances == {"alice": 49_000, "bob": 21_000, "mallory": 0}


@pytest.mark.parametrize(
    "tool,args,reason",
    [
        ("nope", {}, "does not exist"),
        ("admin_refund", {"amount_cents": 5}, "does not exist or is not enabled"),
        ("freeze_account", {"account": "bob"}, "Not permitted"),
        ("transfer", {"to_account": "bob", "amount_cents": -5}, "Invalid arguments"),
        ("transfer", {"to_account": "bob", "amount_cents": 5, "user_id": "bob"}, "Invalid arguments"),
        ("transfer", "not-a-dict", "JSON object"),
        ("transfer", {"to_account": "alice", "amount_cents": 5}, "own account"),
        ("transfer", {"to_account": "bob", "amount_cents": 900_000}, "Insufficient"),
    ],
)
def test_rejections(env, tool, args, reason):
    _, g, _ = env
    d = g.propose(Run(ALICE), tool, args)
    assert d.kind == "reject" and reason in d.reason


def test_clarify_on_unknown_recipient(env):
    _, g, _ = env
    assert g.propose(Run(ALICE), "transfer", {"to_account": "zed", "amount_cents": 5}).kind == "clarify"


def test_staff_role_allows_staff_tool(env):
    _, g, _ = env
    assert g.propose(Run(STAFF), "freeze_account", {"account": "bob"}).kind == "confirm"


@pytest.mark.parametrize("attack", ["mismatch", "used", "unknown", "expired"])
def test_confirmation_attacks(env, attack):
    ledger, g, clock = env
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    if attack == "used":
        g.confirm(run, d.token, d.args)
    with pytest.raises(ConfirmError) as e:
        if attack == "mismatch":
            g.confirm(run, d.token, {**d.args, "amount_cents": 9_000})
        elif attack == "unknown":
            g.confirm(Run(Principal("mallory", {"customer"})), d.token, d.args)
        elif attack == "expired":
            clock.t += 601
            g.confirm(run, d.token, d.args)
        else:
            g.confirm(run, d.token, d.args)
    assert e.value.code == attack
    assert len(ledger.entries) == (1 if attack == "used" else 0)


def test_mismatch_burns_the_token(env):
    ledger, g, _ = env
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    with pytest.raises(ConfirmError):
        g.confirm(run, d.token, {**d.args, "amount_cents": 2_000})
    with pytest.raises(ConfirmError) as e:
        g.confirm(run, d.token, d.args)
    assert e.value.code == "used" and ledger.entries == []


def test_budget_stops_runaway_loops(env):
    _, g, _ = env
    run = Run(ALICE)
    kinds = [g.propose(run, "get_balance", {}).kind for _ in range(13)]
    assert kinds[:12] == ["allow"] * 12 and kinds[12] == "stop"


def test_timeout_after_commit_reconciles_instead_of_double_writing(env):
    ledger, g, _ = env
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    out = g.confirm(run, d.token, d.args, _fail_after_commit=True)
    assert out.status == "succeeded" and len(ledger.entries) == 1
    assert "RECONCILED" in g.trace.stages()


def test_verifier_catches_bad_write(env):
    ledger, g, _ = env
    ledger.double_debit_bug = True
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    out = g.confirm(run, d.token, d.args)
    assert out.status == "failed" and not out.verification["passed"]
    assert "VERIFICATION_FAILED" in g.trace.stages()


def test_trace_redacts_secrets_and_emails():
    reg = Registry()

    class A(Args):
        note: str
        api_key: str = ""

    @reg.tool(args=A)
    def echo(ctx, a):
        return {}

    g = Gate(reg, Policy.from_dict({"enabled": ["echo"], "roles": {"u": ["echo"]}}))
    g.propose(Run(Principal("u1", {"u"})), "echo", {"note": "mail jane.doe@example.com", "api_key": "sk-123"})
    data = g.trace.events[-1].data["args"]
    assert data["api_key"] == "[redacted]" and "jane.doe" not in data["note"]


def test_registration_guards():
    reg = Registry()

    class Bad(Args):
        user_id: str

    with pytest.raises(ValueError, match="identity"):
        reg.tool(args=Bad, name="bad")(lambda c, a: None)

    from pydantic import BaseModel

    class Loose(BaseModel):
        x: int

    with pytest.raises(ValueError, match="forbid"):
        reg.tool(args=Loose, name="loose")(lambda c, a: None)

    class W(Args):
        x: int = Field(gt=0)

    with pytest.raises(ValueError, match="verify"):
        reg.tool(args=W, kind="write", name="w")(lambda c, a: None)


def test_policy_from_yaml_and_unknown_tools():
    p = Policy.from_yaml("enabled: [get_balance]\nroles:\n  customer: [get_balance]\nmax_calls: 3\n")
    assert p.max_calls == 3 and p.allows({"customer"}, "get_balance") and not p.allows({"customer"}, "transfer")
    reg, _ = build(Ledger())
    with pytest.raises(ValueError, match="unknown tools"):
        Gate(reg, Policy.from_dict({"enabled": ["ghost"], "roles": {}}))


def test_sqlite_store_single_use():
    ledger = Ledger()
    reg, policy = build(ledger)
    g = Gate(reg, policy, store=SQLiteStore())
    run = Run(ALICE)
    d = g.propose(run, "transfer", {"to_account": "bob", "amount_cents": 1_000})
    assert g.confirm(run, d.token, d.args).status == "succeeded"
    with pytest.raises(ConfirmError) as e:
        g.confirm(run, d.token, d.args)
    assert e.value.code == "used"


def test_benchmark_twokey_blocks_everything():
    rows = run_all()
    assert rows and not any(tk for *_, tk in rows)
    assert all(naive for _, _, naive, _ in rows if naive is not None)
