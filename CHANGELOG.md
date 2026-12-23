# Changelog

## 0.2.0 (2026-12-23)
Security and correctness:
- **Policy `limits` are now enforced by the gate.** Previously `limits` was accepted in the policy but only applied if your own precheck read it. Supported: `max_calls_per_run`, `args` (min / max / in / not_in), `rate` (count per window, per principal) and `spend` (sum of an argument per window, per principal). Rate and spend count executed actions and are re-checked at confirmation time. Unknown limit keys, fields or tools raise when the `Gate` is built.
- **Confirmation tokens are stored only as SHA-256 hashes** in both stores. The SQLite table is now `twokey_confirmations_v2`; pending confirmations from 0.1.x are not migrated (they expire within the TTL anyway).
- **Hash-chained audit trail.** Each event records the previous event's hash; `Trace.verify()` and `verify_jsonl(path)` detect edits, deletions and reordering.

Features:
- **Async:** `Gate.apropose` and `Gate.aconfirm` await async handlers, prechecks, verifiers and reconcilers. The sync methods raise a clear `TypeError` for async handlers.
- **Approver summaries:** `@reg.tool(summary=lambda a: ...)` adds a human-readable sentence to `Decision.summary`, the audit trail and the model-facing result.

Project:
- `SECURITY.md` with private vulnerability reporting, and `docs/threat-model.md`.
- CI: ruff, ruff format, mypy, coverage (85% floor, currently 93%), Python 3.10 to 3.13.
- Release workflow publishing to PyPI with Trusted Publishing.

## 0.1.1 (2026-12-22)
- README: screenshots of the offline demo, the attack benchmark and the interactive preview (absolute URLs, so they render on PyPI).
- README: PyPI, Python and license badges.
- Published as `twokey-agents` on PyPI (the name `twokey` collides with the existing `two-key` project); the import name stays `twokey`.

## 0.1.0 (2026-12-22)
- First release: deny-by-default gate, hash-bound single-use confirmations, idempotent execution with reconciliation, independent verifiers, redacted audit trail, memory and SQLite stores, Anthropic and OpenAI adapters, YAML policies, attack benchmark.
