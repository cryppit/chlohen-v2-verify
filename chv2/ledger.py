"""Nonce ledgers for replay protection (draft §5 step 17).

claim(key) is one atomic check-and-insert: True the first time a key is seen, False after that.
The verifier calls it only after every other check has passed, so a refused bundle never writes.
"""
import sqlite3
import threading


class MemoryLedger:
    def __init__(self):
        self._seen, self._lock = set(), threading.Lock()

    def claim(self, key: str) -> bool:
        with self._lock:
            if key in self._seen:
                return False
            self._seen.add(key)
            return True


class SqliteLedger:
    """A ledger file shared by every verifier process that opens it. The primary key makes claim atomic."""

    def __init__(self, path):
        self._db = sqlite3.connect(str(path), isolation_level=None, timeout=10)
        self._db.execute("CREATE TABLE IF NOT EXISTS seen (key TEXT PRIMARY KEY, at INTEGER DEFAULT (unixepoch()))")

    def claim(self, key: str) -> bool:
        try:
            self._db.execute("INSERT INTO seen (key) VALUES (?)", (key,))
            return True
        except sqlite3.IntegrityError:
            return False
