"""Session vaults for multi-turn / agent use.

In memory only (a restart wipes everything). A session expires after VEIL_SESSION_IDLE_S
(default 30 min) without use or VEIL_SESSION_MAX_S (default 4h) after creation, whichever
comes first. Session ids are 128-bit random and act as bearer secrets: never log them raw.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field

from veil.vault import Vault


class SessionLimit(Exception):
    """Too many live sessions."""


@dataclass
class Session:
    id: str
    vault: Vault
    created: float
    last_used: float
    lock: threading.Lock = field(default_factory=threading.Lock)  # one turn at a time


class SessionStore:
    def __init__(
        self,
        idle_s: float = float(os.getenv("VEIL_SESSION_IDLE_S", "1800")),
        max_s: float = float(os.getenv("VEIL_SESSION_MAX_S", "14400")),
        max_sessions: int = int(os.getenv("VEIL_MAX_SESSIONS", "1000")),
        max_entries: int = int(os.getenv("VEIL_MAX_VAULT_ENTRIES", "500")),
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.idle_s, self.max_s = idle_s, max_s
        self.max_sessions, self.max_entries = max_sessions, max_entries
        self.clock = clock
        self._sessions: dict[str, Session] = {}
        self._lock = threading.Lock()

    def _expired(self, s: Session, now: float) -> bool:
        return now - s.last_used > self.idle_s or now - s.created > self.max_s

    def _sweep(self, now: float) -> None:
        for sid in [sid for sid, s in self._sessions.items() if self._expired(s, now)]:
            self._sessions.pop(sid).vault.wipe()

    def expires_in(self, s: Session) -> int:
        now = self.clock()
        return max(0, int(min(s.last_used + self.idle_s, s.created + self.max_s) - now))

    def create(self) -> Session:
        now = self.clock()
        with self._lock:
            self._sweep(now)
            if len(self._sessions) >= self.max_sessions:
                raise SessionLimit
            sid = secrets.token_hex(16)  # 128-bit
            s = Session(sid, Vault(max_entries=self.max_entries), now, now)
            self._sessions[sid] = s
            return s

    def get(self, sid: str, touch: bool = True) -> Session | None:
        now = self.clock()
        with self._lock:
            s = self._sessions.get(sid)
            if s is None:
                return None
            if self._expired(s, now):
                self._sessions.pop(sid).vault.wipe()
                return None
            if touch:
                s.last_used = now
            return s

    def delete(self, sid: str) -> bool:
        with self._lock:
            s = self._sessions.pop(sid, None)
        if s is None:
            return False
        s.vault.wipe()
        return True

    def __len__(self) -> int:
        return len(self._sessions)


def session_ref(sid: str) -> str:
    """Short non-reversible reference for logs (the raw id is a bearer secret)."""
    return hashlib.sha256(sid.encode()).hexdigest()[:12]


STORE = SessionStore()
