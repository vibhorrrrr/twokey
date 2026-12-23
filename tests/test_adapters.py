import json

from twokey import Gate, Principal, Run
from twokey.adapters import anthropic_result, anthropic_tools, openai_result, openai_tools, parse_anthropic, parse_openai
from twokey.bench.bank import Ledger, build

ALICE = Principal("alice", {"customer"})


def gate():
    reg, policy = build(Ledger())
    return Gate(reg, policy)


def test_tool_lists_only_show_permitted_tools():
    g = gate()
    names = {t["function"]["name"] for t in openai_tools(g, ALICE)}
    assert names == {"get_balance", "transfer"}
    a = anthropic_tools(g, ALICE)
    assert {t["name"] for t in a} == names and all("input_schema" in t for t in a)


def test_openai_roundtrip_with_malformed_json():
    g = gate()
    msg = {
        "tool_calls": [
            {"id": "c1", "function": {"name": "transfer", "arguments": '{"to_account":"bob","amount_cents":500}'}},
            {"id": "c2", "function": {"name": "transfer", "arguments": "{oops"}},
        ]
    }
    props = parse_openai(msg)
    run = Run(ALICE)
    d1, d2 = (g.propose(run, p.tool, p.args) for p in props)
    assert d1.kind == "confirm" and d2.kind == "reject"
    out = openai_result(props[0], d1)
    assert out["role"] == "tool" and json.loads(out["content"])["status"] == "awaiting_confirmation"


def test_anthropic_roundtrip():
    g = gate()
    msg = {"content": [{"type": "text", "text": "ok"}, {"type": "tool_use", "id": "t1", "name": "get_balance", "input": {}}]}
    (p,) = parse_anthropic(msg)
    d = g.propose(Run(ALICE), p.tool, p.args)
    r = anthropic_result(p, d)
    assert r["tool_use_id"] == "t1" and not r["is_error"] and json.loads(r["content"])["result"]["balance_cents"] == 50_000
