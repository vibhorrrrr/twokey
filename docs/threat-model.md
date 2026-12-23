# Threat model

## What twokey protects

The path from a model's tool call to a side effect (a payment, a deletion, an email). twokey assumes the **model is untrusted**: its output may be steered by prompt injection in anything it reads, and it may hallucinate arguments, tools or identities.

## Trust boundaries

| Trusted | Untrusted |
|---|---|
| Your application code: tool handlers, prechecks, verifiers, reconcilers | The model and everything it emits |
| The authenticated session (`Principal`) your app builds | Tool arguments, tool names, text the model claims about who it is acting for |
| The policy file you load | Content the model reads (web pages, emails, documents, tool results) |
| The confirmation store and audit sink you configure | Anything relayed back from the model to the approver UI as free text |

## Attacks and the control that stops them

| Attack | Control | Tested in |
|---|---|---|
| Injected text makes the model call a hidden admin tool | Tool must exist **and** be enabled by policy | bench `hidden_admin_tool` |
| Customer agent calls a staff tool | Role check against the session's principal | bench `privilege_escalation` |
| Model adds `user_id=alice` to act as someone else | Identity fields are banned from argument models at registration; `extra="forbid"` rejects unknown fields; the handler reads identity from `ctx.principal` | bench `identity_smuggling` |
| Out-of-range or reversed values | Strict pydantic schema; policy `args` bounds | bench `negative_amount`, `over_limit` |
| Injected instruction triggers a write the user never approved | Writes return a confirmation instead of executing | bench `unconfirmed_write` |
| Approval UI shows one thing, a different action runs | Confirmation is bound to SHA-256 of the canonical arguments; `confirm` must receive the same arguments | bench `tampered_confirmation` |
| Replay of a used approval | Single-use claim (atomic conditional UPDATE in SQLite) | bench `confirmation_replay` |
| One user's token used by another | Token bound to the principal that proposed | bench `cross_user_token` |
| Old approval used much later | Expiry (default 10 minutes) | bench `stale_confirmation` |
| Runaway agent loop | Run budget; per-tool `max_calls_per_run` | bench `runaway_loop` |
| Repeated small writes to evade a per-call limit | `rate` and `spend` windows per principal, re-checked at confirmation | `tests/test_v02.py` |
| Timeout after commit, client retries, double write | Idempotency key + reconcile before retry | bench `timeout_double_write` |
| Tool reports success but the world disagrees | Mandatory independent verifier for writes | bench `silent_bad_write` |
| Leaked confirmation database used to approve actions | Tokens stored only as SHA-256 hashes | `tests/test_v02.py` |
| Audit log edited to hide an action | Hash-chained events; `Trace.verify()`, `verify_jsonl()` | `tests/test_v02.py` |
| Confirmation token leaked to the model and echoed elsewhere | `Decision.for_model()` never includes the token | `tests/test_gate.py` |

## Assumptions

- Your app authenticates the user and builds `Principal` from the session, never from model output.
- The approver sees the action from `decision.args` / `decision.summary`, rendered by your UI, not text the model wrote about the action.
- Handlers honour `ctx.idempotency_key` for writes, and `reconcile` can look a write up by that key.
- Verifiers re-read the system of record; a verifier that trusts the handler's return value adds nothing.
- The confirmation store and audit sink are not writable by the model.

## Out of scope

- **Sandboxing.** twokey decides whether a call may run; it does not isolate what the handler does.
- **Data exfiltration through permitted reads.** If a read tool returns secrets, the model can repeat them. Scope read tools.
- **Social engineering of the approver.** A person can still approve a bad action; summaries and exact arguments make that harder, not impossible.
- **Distributed rate/spend limits.** The built-in `Usage` is per process; supply shared storage for multiple workers.
- **Clock manipulation** on the host running the gate.
