"""twokey: the two-person rule for AI agents.

The model proposes. Policy authorises. A person confirms the exact action.
The service executes once. An independent verifier checks the result."""

from .audit import JsonlSink, Trace, redact, verify_jsonl
from .context import Principal, Run
from .gate import ConfirmError, Decision, Gate, Outcome, ToolContext
from .limits import Usage
from .policy import Policy
from .store import MemoryStore, SQLiteStore, args_hash, token_hash
from .tools import Args, Registry, Tool
from .verify import Check, Checks

__all__ = [
    "Args",
    "Registry",
    "Tool",
    "Policy",
    "Principal",
    "Run",
    "Gate",
    "Decision",
    "Outcome",
    "ToolContext",
    "ConfirmError",
    "Checks",
    "Check",
    "Trace",
    "JsonlSink",
    "redact",
    "MemoryStore",
    "SQLiteStore",
    "args_hash",
    "token_hash",
    "Usage",
    "verify_jsonl",
]
__version__ = "0.2.0"
