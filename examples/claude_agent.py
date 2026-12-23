"""A Claude banking agent behind twokey.

Run:  pip install twokey-agents anthropic
      ant auth login        # or set ANTHROPIC_API_KEY
      python examples/claude_agent.py "Send 25 euros to bob for lunch"

Claude only *proposes* tool calls. twokey checks each one; transfers stop at a
confirmation that you approve in the terminal, bound to the exact amount and
recipient, and an independent verifier re-reads the ledger afterwards.
"""

import json
import sys

import anthropic

from twokey import ConfirmError, Gate, Principal, Run
from twokey.adapters import anthropic_result, anthropic_tools, parse_anthropic
from twokey.bench.bank import Ledger, build

ledger = Ledger()
registry, policy = build(ledger)
gate = Gate(registry, policy)
me = Principal("alice", {"customer"})  # from your auth session, never from the model
run = Run(me)

client = anthropic.Anthropic()
messages = [{"role": "user", "content": sys.argv[1] if len(sys.argv) > 1 else "What's my balance? Then send 25 euros to bob."}]

while True:
    response = client.beta.messages.create(
        model="claude-opus-5-5",
        max_tokens=16000,
        betas=["server-side-fallback-2026-07-01"],
        fallbacks="default",  # if a request is declined, the API retries it on a fallback model
        system="You are Alice's banking assistant. Amounts are in cents. Use the tools; transfers need Alice's confirmation.",
        tools=anthropic_tools(gate, me),
        messages=messages,
    )
    if response.stop_reason == "refusal":
        print("The request was declined.")
        break
    messages.append({"role": "assistant", "content": response.content})
    if response.stop_reason != "tool_use":
        print(next((b.text for b in response.content if b.type == "text"), ""))
        break

    results = []
    for proposal in parse_anthropic(response):
        decision = gate.propose(run, proposal.tool, proposal.args)
        block = anthropic_result(proposal, decision)
        if decision.kind == "confirm":
            print(f"\nClaude wants to run {decision.tool} with {json.dumps(decision.args)}")
            if input("Approve? [y/N] ").strip().lower() == "y":
                try:
                    outcome = gate.confirm(run, decision.token, decision.args)
                    block["content"] = json.dumps(
                        {"status": outcome.status, "result": outcome.result, "verified": (outcome.verification or {}).get("passed")},
                        default=str,
                    )
                    block["is_error"] = outcome.status != "succeeded"
                except ConfirmError as e:
                    block["content"], block["is_error"] = json.dumps({"status": "rejected", "reason": e.reason}), True
            else:
                block["content"], block["is_error"] = json.dumps({"status": "declined", "reason": "Alice declined."}), True
        results.append(block)
    messages.append({"role": "user", "content": results})  # all results for this turn in one message

print("\nAudit trail:", " -> ".join(gate.trace.stages()))
