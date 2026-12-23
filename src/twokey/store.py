"""Confirmation records: single use, user-bound, bound to the exact arguments, expiring."""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Protocol


def canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str, ensure_ascii=False)


def args_hash(tool: str, args: dict) -> str:
    return hashlib.sha256(canonical({"tool": tool, "args": args}).encode()).hexdigest()


def token_hash(token: str) -> str:
    """Tokens are stored only as SHA-256 hashes, so a leaked store cannot be used to approve actions."""
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Confirmation:
    token: str  # the plaintext token lives only in the proposal's Decision; stores keep token_hash(token)
    run_id: str
    principal_id: str
    tool: str
    args: dict
    args_hash: str
    idempotency_key: str
    expires_at: float
    used_at: float | None = None


class ConfirmationStore(Protocol):
    def put(self, c: Confirmation) -> None: ...
    def claim(self, token: str, principal_id: str, now: float) -> tuple[Confirmation | None, str | None]: ...


def new_confirmation(run_id: str, principal_id: str, tool: str, args: dict, ttl: int, now: float | None = None) -> Confirmation:
    now = time.time() if now is None else now
    return Confirmation(
        secrets.token_urlsafe(24), run_id, principal_id, tool, args, args_hash(tool, args), f"{run_id}-{secrets.token_hex(8)}", now + ttl
    )


class MemoryStore:
    """Thread-safe in-process store. Use SQLiteStore (or your own) across processes."""

    def __init__(self) -> None:
        self._d: dict[str, Confirmation] = {}
        self._lock = threading.Lock()

    def put(self, c: Confirmation) -> None:
        with self._lock:
            self._d[token_hash(c.token)] = Confirmation(**{**c.__dict__, "token": token_hash(c.token)})

    def claim(self, token: str, principal_id: str, now: float):
        """Atomically mark a confirmation used. Returns (confirmation, error)."""
        with self._lock:
            c = self._d.get(token_hash(token))
            if c is None or c.principal_id != principal_id:
                return None, "unknown"
            if c.used_at is not None:
                return c, "used"
            if c.expires_at <= now:
                return c, "expired"
            c.used_at = now
            return c, None


class SQLiteStore:
    """Durable store; ``claim`` is a single conditional UPDATE, so a token can be used once even under concurrency."""

    def __init__(self, path: str = ":memory:") -> None:
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._lock = threading.Lock()
        self._db.execute("""CREATE TABLE IF NOT EXISTS twokey_confirmations_v2 (
            token_hash TEXT PRIMARY KEY, run_id TEXT, principal_id TEXT, tool TEXT, args TEXT, args_hash TEXT,
            idempotency_key TEXT, expires_at REAL, used_at REAL)""")

    def put(self, c: Confirmation) -> None:
        with self._lock:
            self._db.execute(
                "INSERT INTO twokey_confirmations_v2 VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    token_hash(c.token),
                    c.run_id,
                    c.principal_id,
                    c.tool,
                    canonical(c.args),
                    c.args_hash,
                    c.idempotency_key,
                    c.expires_at,
                    c.used_at,
                ),
            )

    def claim(self, token: str, principal_id: str, now: float):
        with self._lock:
            th = token_hash(token)
            cur = self._db.execute(
                "UPDATE twokey_confirmations_v2 SET used_at=? WHERE token_hash=? AND principal_id=? AND used_at IS NULL AND expires_at>?",
                (now, th, principal_id, now),
            )
            row = self._db.execute(
                "SELECT * FROM twokey_confirmations_v2 WHERE token_hash=? AND principal_id=?", (th, principal_id)
            ).fetchone()
            if row is None:
                return None, "unknown"
            c = Confirmation(row[0], row[1], row[2], row[3], json.loads(row[4]), row[5], row[6], row[7], row[8])
            if cur.rowcount == 1:
                return c, None
            return c, ("used" if row[8] is not None else "expired")
