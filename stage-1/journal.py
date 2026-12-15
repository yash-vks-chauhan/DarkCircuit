import sqlite3
from contextlib import closing
from hashlib import sha256
from pathlib import Path

from model import Fleet
from validation import decode_json, encode_json, fields, mutation_body, require, reset_body


FORMAT = "exposure-stage-1-journal-v2"
ROW_COLUMNS = "role, scope, request_key, operation, target, body, status, response"
SUCCESS = {
    "releases": 201, "advisories": 201, "exploited": 200, "scans": 200,
    "changes": 200, "tokens": 200, "plans": 201,
}
REFUSALS = {
    403: {"forbidden"},
    404: {"not_found"},
    409: {"stale_time", "already_released", "already_exists", "already_exploited",
          "unknown_release", "token_taken", "already_planned"},
    422: {"validation_failed"},
}


def replay(fleet, row, validate=False):
    _, _, _, operation, target, body, status, response = row
    if status in (200, 201):
        request = decode_json(body.encode())
        if validate:
            mutation_body(operation, request)
            require(request["day"] >= fleet.day, "Invalid journal day.")
        advisory = decode_json(response.encode()) if operation in ("advisories", "exploited") else None
        fleet.apply(operation, target, request, advisory)
    elif validate:
        result = decode_json(response.encode())
        fields(result, ("error",))
        fields(result["error"], ("code", "message"))
        code, message = result["error"]["code"], result["error"]["message"]
        require(type(code) is str and code in REFUSALS[status] and type(message) is str,
                "Invalid journal refusal.")


def checksum(payload):
    try:
        return sha256(encode_json(payload).encode("ascii")).hexdigest()
    except RecursionError:
        require(False, "Invalid export payload.")


def restore(document):
    fields(document, ("format", "payload", "sha256"))
    require(document["format"] == FORMAT, "Unrecognized export format.")
    payload, expected_checksum = document["payload"], document["sha256"]
    fields(payload, ("setup", "requests"))
    require(type(expected_checksum) is str and len(expected_checksum) == 64
            and expected_checksum == checksum(payload), "The export checksum is invalid.")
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
            and operation in SUCCESS and (role, scope) in fleet.tokens
            and 1 <= len(request_key) <= 200 and "\r" not in request_key and "\n" not in request_key
            and type(status) is int and (status == SUCCESS[operation] or status in REFUSALS),
            "Invalid journal record.",
        )
        identity = role, scope, request_key
        require(identity not in seen, "Duplicate request in export.")
        seen.add(identity)
        try:
            request_key.encode()
            target.encode()
            body.encode()
            response.encode()
            replay(fleet, row, validate=True)
        except (AttributeError, IndexError, KeyError, TypeError, ValueError):
            require(False, "Invalid journal history.")
    return setup, records, fleet


class Journal:
    def __init__(self, path):
        self.path = path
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
        return {"format": FORMAT, "payload": payload, "sha256": checksum(payload)}
