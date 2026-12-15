import sqlite3
from base64 import b64decode, b64encode
from contextlib import closing
from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from json import loads
from pathlib import Path

from model import ADVISORY_MUTATIONS, Fleet, MUTATION_ROLES, TARGETED_MUTATIONS
from validation import APIError, decode_json, encode_json, fields, mutation_body, require, reset_body


LEGACY_FORMAT = "exposure-stage-1-journal-v3"
PREVIOUS_FORMAT = "exposure-stage-2-journal-v1"
DEPENDENCY_FORMAT = "exposure-stage-3-journal-v1"
FORMAT = "exposure-stage-4-journal-v1"
EXPORT_PREFIX = b'{"format":' + encode_json(FORMAT).encode("ascii") + b',"payload":'
ROW_COLUMNS = "role, scope, request_key, operation, target, body, status, response"


@dataclass(frozen=True)
class EncodedExport:
    parts: tuple[bytes, ...]


def read_body(raw):
    require(raw is not None, "The body must be valid JSON.")
    return decode_json(raw)


def refusal_fingerprint(raw):
    if raw is None:
        return "unreadable"
    try:
        return encode_json(read_body(raw))
    except (APIError, ValueError, RecursionError):
        # Keep bytes only when canonical JSON cannot reproduce the input.
        return "raw:" + b64encode(raw).decode("ascii")


def inspect_body(operation, fingerprint, stage, ecosystem):
    if fingerprint == "unreadable":
        return None, APIError(422, "validation_failed", "The body must be valid JSON.").response()
    if fingerprint.startswith("raw:"):
        try:
            raw = b64decode(fingerprint[4:], validate=True)
        except ValueError:
            require(False, "Invalid raw request in export.")
        require(refusal_fingerprint(raw) == fingerprint, "Invalid request fingerprint.")
        try:
            body = read_body(raw)
        except APIError as error:
            return None, error.response()
    else:
        body = loads(fingerprint)
        require(encode_json(body) == fingerprint, "Invalid request fingerprint.")
    try:
        mutation_body(operation, body, stage, ecosystem)
    except APIError as error:
        return None, error.response()
    return body, None


def checksum(payload):
    try:
        return sha256(encode_json(payload).encode("ascii")).hexdigest()
    except (RecursionError, ValueError):
        require(False, "Invalid export payload.")


def legacy_response(value):
    if isinstance(value, dict):
        return {key: legacy_response(item) for key, item in value.items() if key != "ecosystem"}
    if isinstance(value, list):
        return [legacy_response(item) for item in value]
    return value


def restore(document):
    fields(document, ("format", "payload", "sha256"))
    formats = (LEGACY_FORMAT, PREVIOUS_FORMAT, DEPENDENCY_FORMAT, FORMAT)
    require(document["format"] in formats, "Unrecognized export format.")
    source_stage = formats.index(document["format"]) + 1
    payload, expected_checksum = document["payload"], document["sha256"]
    payload_fields = ("setup", "requests", "legacy_requests", "prior_requests", "pre_revision_requests")
    fields(payload, payload_fields[:source_stage + 1])
    require(type(expected_checksum) is str and len(expected_checksum) == 64
            and expected_checksum == checksum(payload), "The export checksum is invalid.")
    setup, records = payload["setup"], payload["requests"]
    if setup is not None:
        reset_body(setup)
    require(type(records) is list, "Invalid request journal.")
    legacy_requests = len(records) if source_stage == 1 else payload["legacy_requests"]
    prior_requests = len(records) if source_stage < 3 else payload["prior_requests"]
    pre_revision_requests = len(records) if source_stage < 4 else payload["pre_revision_requests"]
    require(all(type(count) is int for count in (legacy_requests, prior_requests, pre_revision_requests))
            and 0 <= legacy_requests <= prior_requests <= pre_revision_requests <= len(records),
            "Invalid prior request count.")
    fleet = Fleet(setup, prior_requests)
    seen = set()
    # Many deployments submit the same scan on the same day. Cache the parse
    # and body validation while still checking each receipt against its state.
    request_body = lru_cache(maxsize=1024)(inspect_body)
    for index, row in enumerate(records):
        if index == prior_requests and prior_requests:
            fleet.start_history()
        if index == pre_revision_requests and pre_revision_requests:
            fleet.upgrade_floor = fleet.day
        stage = 1 if index < legacy_requests else 2 if index < prior_requests else 3 if index < pre_revision_requests else 4
        require(type(row) is list and len(row) == 8, "Invalid journal record.")
        role, scope, request_key, operation, target, body, status, response = row
        require(
            all(type(value) is str for value in (role, scope, request_key, operation, target, body, response))
            and operation in MUTATION_ROLES and (role, scope) in fleet.tokens
            and (stage != 1 or operation not in ("yanks", "freezes"))
            and (stage >= 4 or operation not in ("amendments", "withdrawal", "acceptances"))
            and bool(target) == (operation in TARGETED_MUTATIONS)
            and 1 <= len(request_key) <= 200 and "\r" not in request_key and "\n" not in request_key
            and type(status) is int,
            "Invalid journal record.",
        )
        identity = role, scope, request_key
        require(identity not in seen, "Duplicate request in export.")
        seen.add(identity)
        caller = role, scope
        target_refusal = None
        try:
            resolved = fleet.mutation_target(caller, operation, target)
        except APIError as error:
            resolved = None
            target_refusal = error.response()
        ecosystem = resolved.package[0] if operation == "amendments" and resolved is not None else "plain"
        try:
            request_key.encode()
            target.encode()
            request, body_refusal = request_body(operation, body, stage, ecosystem)
        except (RecursionError, ValueError):
            require(False, "Invalid request in export.")
        try:
            expected_status, result = target_refusal or body_refusal or fleet.decide(operation, resolved, request, caller, stage)
        except APIError as error:
            expected_status, result = error.response()
        expected_result = legacy_response(result) if stage == 1 else result
        require(status == expected_status and response == encode_json(expected_result), "Inconsistent request receipt.")
        if status in (200, 201):
            fleet.apply(operation, target, request, result)
    if fleet.history_floor is None:
        fleet.start_history()
    if pre_revision_requests and pre_revision_requests == len(records):
        fleet.upgrade_floor = fleet.day
    return setup, records, fleet, legacy_requests, prior_requests, pre_revision_requests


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
            CREATE TABLE IF NOT EXISTS journal_format (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                legacy_requests INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO journal_format VALUES (1, 0);
            CREATE TABLE IF NOT EXISTS history_format (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                prior_requests INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO history_format VALUES (1, 0);
            CREATE TABLE IF NOT EXISTS revisions_format (
                singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
                pre_revision_requests INTEGER NOT NULL
            );
            INSERT OR IGNORE INTO revisions_format VALUES (1, 0);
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
        prior_requests = self.prior_requests(self.db)
        pre_revision_requests = self.pre_revision_requests(self.db)
        fleet = Fleet(self.setup(self.db), prior_requests)
        count = 0
        for index, row in enumerate(self.history(self.db)):
            if index == prior_requests and prior_requests:
                fleet.start_history()
            if index == pre_revision_requests and pre_revision_requests:
                fleet.upgrade_floor = fleet.day
            _, _, _, operation, target, body, status, response = row
            if status in (200, 201):
                advisory = decode_json(response) if operation == "advisories" or operation in ADVISORY_MUTATIONS else None
                fleet.apply(operation, target, decode_json(body), advisory)
            count += 1
        if fleet.history_floor is None:
            fleet.start_history()
        if pre_revision_requests and pre_revision_requests == count:
            fleet.upgrade_floor = fleet.day
        return fleet

    @staticmethod
    def prior_requests(db):
        count, = db.execute("SELECT prior_requests FROM history_format").fetchone()
        return count

    @staticmethod
    def pre_revision_requests(db):
        count, = db.execute("SELECT pre_revision_requests FROM revisions_format").fetchone()
        return count

    def previous(self, caller, key):
        return self.db.execute(
            """SELECT operation, target, body, status, response FROM request
               WHERE role = ? AND scope = ? AND request_key = ?""",
            (*caller, key),
        ).fetchone()

    def append(self, row):
        with self.db:
            self.db.execute(f"INSERT INTO request ({ROW_COLUMNS}) VALUES (?,?,?,?,?,?,?,?)", row)

    def replace(self, setup, history, legacy_requests, prior_requests, pre_revision_requests):
        with self.db:
            self.db.execute("UPDATE setup SET body = ? WHERE singleton = 1", (encode_json(setup),))
            self.db.execute("UPDATE journal_format SET legacy_requests = ? WHERE singleton = 1",
                            (legacy_requests,))
            self.db.execute("UPDATE history_format SET prior_requests = ? WHERE singleton = 1",
                            (prior_requests,))
            self.db.execute("UPDATE revisions_format SET pre_revision_requests = ? WHERE singleton = 1",
                            (pre_revision_requests,))
            self.db.execute("DELETE FROM request")
            self.db.executemany(
                f"INSERT INTO request ({ROW_COLUMNS}) VALUES (?,?,?,?,?,?,?,?)", history
            )

    def export(self):
        # A separate WAL reader gives export a consistent snapshot without
        # holding the API's lock during JSON serialization or network writes.
        with closing(sqlite3.connect(self.path)) as reader:
            reader.execute("BEGIN")
            legacy_requests, = reader.execute("SELECT legacy_requests FROM journal_format").fetchone()
            payload = {"setup": self.setup(reader), "requests": list(self.history(reader)),
                       "legacy_requests": legacy_requests, "prior_requests": self.prior_requests(reader),
                       "pre_revision_requests": self.pre_revision_requests(reader)}
        # Hash the same canonical payload bytes that go in the response.
        encoded_payload = encode_json(payload).encode("ascii")
        digest = sha256(encoded_payload).hexdigest().encode("ascii")
        return EncodedExport((EXPORT_PREFIX, encoded_payload, b',"sha256":"' + digest + b'"}'))
