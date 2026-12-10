"""Durable replay admission for an authenticated control command."""
from contextlib import closing
from hashlib import sha256
from pathlib import Path
import sqlite3
import time

from mcp.shared.exceptions import MCPError
from mcp_types import INVALID_PARAMS


REPLAY_CODE = -32007
REPLAY_STORE_CODE = -32008
DB_PATH = Path(__file__).resolve().parent / "local-runs" / "replay.sqlite3"
MAX_DB_BYTES = 8 * 1024 * 1024
RETENTION_SECONDS = 300


def check_timestamp(timestamp, now):
    if not int(now) - 120 <= timestamp <= int(now) + 5:
        raise MCPError(INVALID_PARAMS, "timestamp_outside_window")


class ReplayStore:
    def __init__(self, path=DB_PATH, *, max_entries=8192, clock=time.time):
        self.path = Path(path)
        self.max_entries = max_entries
        self.clock = clock

    def register(self, issuer, subject, nonce, timestamp, command_id):
        key = (issuer, sha256(subject.encode("utf-8", "surrogatepass")).digest(), nonce)
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with closing(sqlite3.connect(self.path, timeout=1)) as db, db:
                db.execute("PRAGMA synchronous=FULL")
                page_size = db.execute("PRAGMA page_size").fetchone()[0]
                page_limit = MAX_DB_BYTES // page_size
                actual_limit = db.execute(f"PRAGMA max_page_count={page_limit}").fetchone()[0]
                if actual_limit > page_limit:
                    raise MCPError(REPLAY_STORE_CODE, "replay_store_full")
                db.execute("BEGIN IMMEDIATE")
                now = self.clock()
                # Time may have passed since argument validation or while waiting for the writer.
                check_timestamp(timestamp, now)
                db.execute("""CREATE TABLE IF NOT EXISTS nonces (
                    issuer TEXT NOT NULL, subject_hash BLOB NOT NULL, nonce TEXT NOT NULL,
                    command_id TEXT NOT NULL, expires_at REAL NOT NULL,
                    PRIMARY KEY (issuer, subject_hash, nonce)
                ) WITHOUT ROWID""")
                db.execute("CREATE INDEX IF NOT EXISTS nonces_expiry ON nonces(expires_at)")
                db.execute("DELETE FROM nonces WHERE expires_at <= ?", (now,))
                previous = db.execute("""SELECT command_id FROM nonces
                    WHERE issuer=? AND subject_hash=? AND nonce=?""", key).fetchone()
                if previous:
                    raise MCPError(REPLAY_CODE, "nonce_already_registered", {"commandId": previous[0]})
                if db.execute("SELECT count(*) FROM nonces").fetchone()[0] >= self.max_entries:
                    raise MCPError(REPLAY_STORE_CODE, "replay_store_full")
                db.execute("INSERT INTO nonces(issuer, subject_hash, nonce, command_id, expires_at) "
                           "VALUES (?, ?, ?, ?, ?)", (*key, command_id, now + RETENTION_SECONDS))
            # The connection commits before the caller can permit dispatch.
        except (OSError, sqlite3.Error):
            raise MCPError(REPLAY_STORE_CODE, "replay_store_unavailable") from None
