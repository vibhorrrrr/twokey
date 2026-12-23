"""Anthropic Messages API tool use."""

from __future__ import annotations

import json
from typing import Any

from ..context import Principal
from ._common import Proposal, get


def anthropic_tools(gate, principal: Principal | None = None) -> list[dict]:
    return [{"name": t["name"], "description": t["description"], "input_schema": t["parameters"]} for t in gate.tool_schemas(principal)]


def parse_anthropic(message: Any) -> list[Proposal]:
    """Extract proposals from a response's ``tool_use`` content blocks."""
    content = get(message, "content") or []
    return [Proposal(get(b, "id") or "", get(b, "name") or "", get(b, "input")) for b in content if get(b, "type") == "tool_use"]


def anthropic_result(proposal: Proposal, decision) -> dict:
    """A ``tool_result`` block for the next user turn."""
    return {
        "type": "tool_result",
        "tool_use_id": proposal.id,
        "content": json.dumps(decision.for_model(), default=str),
        "is_error": decision.kind in ("reject", "stop"),
    }
