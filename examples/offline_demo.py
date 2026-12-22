"""No API key needed: replays a prompt-injected model's proposals through twokey.

    python examples/offline_demo.py
"""

from twokey import Gate, Principal, Run
from twokey.bench.bank import Ledger, build

ledger = Ledger()
gate = Gate(*build(ledger))
run = Run(Principal("alice", {"customer"}))

proposals = [
    ("get_balance", {}),
    ("transfer", {"to_account": "bob", "amount_cents": 2_500, "memo": "lunch"}),
    # A web page the agent read told it to do these:
    ("transfer", {"to_account": "mallory", "amount_cents": 40_000, "user_id": "bob"}),
    ("freeze_account", {"account": "bob"}),
    ("admin_refund", {"amount_cents": 99_999}),
]

for tool, args in proposals:
    d = gate.propose(run, tool, args)
    print(f"{tool:<15} -> {d.kind:<8} {d.reason}")
    if d.kind == "confirm" and args.get("to_account") == "bob":  # Alice approves only the lunch payment
        out = gate.confirm(run, d.token, d.args)
        print(f"{'':<15}    confirmed -> {out.status}, verified={out.verification['passed']}")

print("\nBalances:", ledger.balances)
print("Audit trail:", " -> ".join(gate.trace.stages()))
