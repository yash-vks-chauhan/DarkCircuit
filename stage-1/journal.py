import hmac
import sqlite3
from contextlib import closing
from pathlib import Path

from model import Fleet
from validation import decode_json, encode_json, fields, require, reset_body


FORMAT = "exposure-stage-1-journal-v1"
ROW_COLUMNS = "role, scope, request_key, operation, target, body, status, response"
OPERATIONS = {"releases", "advisories", "exploited", "scans", "changes", "tokens", "plans"}


def replay(fleet, row):
    _, _, _, operation, target, body, status, response = row
    if status in (200, 201):
        fleet.apply(operation, target, decode_json(body.encode()), decode_json(response.encode()))


def signature(payload, key):
    return hmac.digest(key, encode_json(payload).encode("ascii"), "sha256").hex()


def restore(document, key):
    fields(document, ("format", "payload", "signature"))
    require(document["format"] == FORMAT, "Unrecognized export format.")
    payload, seal = document["payload"], document["signature"]
    fields(payload, ("setup", "requests"))
    require(
        type(seal) is str and seal.isascii() and len(seal) == 64
        and hmac.compare_digest(seal, signature(payload, key)),
        "The export signature is invalid.",
    )
    setup, records = payload["setup"], payload["requests"]
    if setup is not None:
        reset_body(setup)
    require(type(records) is list, "Invalid request journal.")
    fleet = Fleet(setup)
    seen = set()
    for row in records:
        require(type(row) is list and len(row) == 8, "Invalid journal record.")
        role, scope, request_key, operation, target, body, status, response = row
        require(
            all(type(value) is str for value in (role, scope, request_key, operation, target, body, response))
            and operation in OPERATIONS and (role, scope) in fleet.tokens
            and 1 <= len(request_key) <= 200
            and type(status) is int and status in (200, 201, 404, 409),
            "Invalid journal record.",
        )
        identity = role, scope, request_key
        require(identity not in seen, "Duplicate request in export.")
        seen.add(identity)
        try:
            replay(fleet, row)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            require(False, "Invalid journal history.")
    return setup, records, fleet


class Journal:
    def __init__(self, path, export_key):
        self.path = path
        self.export_key = export_key
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS setup (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                body TEXT NOT NULL
            );
            INSERT OR IGNORE INTO setup VALUES (1, 'null');
            CREATE TABLE IF NOT EXISTS request (
                sequence INTEGER PRIMARY KEY,
                role TEXT NOT NULL,
                scope TEXT NOT NULL,
                request_key TEXT NOT NULL,
                operation TEXT NOT NULL,
                target TEXT NOT NULL,
                body TEXT NOT NULL,
                status INTEGER NOT NULL,
                response TEXT NOT NULL,
                UNIQUE (role, scope, request_key)
            );
        """)

    @staticmethod
    def setup(db):
        raw, = db.execute("SELECT body FROM setup WHERE singleton = 1").fetchone()
        return decode_json(raw.encode())

    @staticmethod
    def history(db):
        return db.execute(f"SELECT {ROW_COLUMNS} FROM request ORDER BY sequence")

    def load(self):
        fleet = Fleet(self.setup(self.db))
        for row in self.history(self.db):
            replay(fleet, row)
        return fleet

    def previous(self, caller, key):
        return self.db.execute(
            """SELECT operation, target, body, status, response FROM request
               WHERE role = ? AND scope = ? AND request_key = ?""",
            (*caller, key),
        ).fetchone()

    def append(self, row):
        with self.db:
            self.db.execute(f"INSERT INTO request ({ROW_COLUMNS}) VALUES (?,?,?,?,?,?,?,?)", row)

    def replace(self, setup, history=()):
        with self.db:
            self.db.execute("UPDATE setup SET body = ? WHERE singleton = 1", (encode_json(setup),))
            self.db.execute("DELETE FROM request")
            self.db.executemany(
                f"INSERT INTO request ({ROW_COLUMNS}) VALUES (?,?,?,?,?,?,?,?)", history
            )

    def export(self):
        # A separate WAL reader gives export a consistent snapshot without
        # holding the API's lock during JSON serialization or network writes.
        with closing(sqlite3.connect(self.path)) as reader:
            reader.execute("BEGIN")
            payload = {"setup": self.setup(reader), "requests": list(self.history(reader))}
        return {"format": FORMAT, "payload": payload, "signature": signature(payload, self.export_key)}
