"""OpenAI Chat Completions / Responses-style function calling."""

from __future__ import annotations

import json
from typing import Any

from ..context import Principal
from ._common import Proposal, get


def openai_tools(gate, principal: Principal | None = None) -> list[dict]:
    return [
        {"type": "function", "function": {"name": t["name"], "description": t["description"], "parameters": t["parameters"]}}
        for t in gate.tool_schemas(principal)
    ]


def parse_openai(message: Any) -> list[Proposal]:
    """Extract proposals from an assistant message's ``tool_calls``. Malformed JSON stays a string so the gate rejects it."""
    out = []
    for call in get(message, "tool_calls") or []:
        fn = get(call, "function") or {}
        raw = get(fn, "arguments") or "{}"
        try:
            args = json.loads(raw) if isinstance(raw, str) else raw
        except json.JSONDecodeError:
            args = raw
        out.append(Proposal(get(call, "id") or "", get(fn, "name") or "", args))
    return out


def openai_result(proposal: Proposal, decision) -> dict:
    return {"role": "tool", "tool_call_id": proposal.id, "content": json.dumps(decision.for_model(), default=str)}
