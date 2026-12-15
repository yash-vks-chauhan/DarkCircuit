import os
import sys
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.parse import parse_qs, unquote

from journal import Journal, restore
from model import Fleet, conflict, not_found
from validation import APIError, ID, decode_json, encode_json, mutation_body, require, reset_body


sys.set_int_max_str_digits(0)

ROUTES = {
    ("GET", "/advisories/{id}"): ("advisory", ("ops",)),
    ("GET", "/deployments/{id}"): ("deployment", ("team", "ops")),
    ("GET", "/exposures"): ("exposures", ("team", "ops")),
    ("GET", "/summary"): ("summary", ("ops",)),
    ("POST", "/releases"): ("releases", ("feed",)),
    ("POST", "/advisories"): ("advisories", ("feed",)),
    ("POST", "/advisories/{id}/exploited"): ("exploited", ("feed",)),
    ("POST", "/deployments/{id}/scans"): ("scans", ("scanner",)),
    ("POST", "/deployments/{id}/changes"): ("changes", ("ops",)),
    ("POST", "/tokens"): ("tokens", ("ops",)),
    ("POST", "/plans"): ("plans", ("ops",)),
}


def exposure_query(fleet, caller, query):
    params = parse_qs(query, keep_blank_values=True)
    filters = params.get("deployment_id", [])
    # Resolve the deployment the same way as a deployment path, including
    # ownership, before checking the remaining query parameters.
    for did in filters:
        fleet.deployment(did, caller)
    require(len(filters) <= 1, "Specify at most one deployment_id.")
    limits = params.get("limit", ["100"])
    require(
        len(limits) == 1 and limits[0].isascii() and limits[0].isdecimal(),
        "Invalid limit.",
    )
    limit = int(limits[0])
    require(1 <= limit <= 500, "Invalid limit.")
    cursors = params.get("after", [])
    require(len(cursors) <= 1, "Specify at most one cursor.")
    after = ("", "")
    if cursors:
        parts = cursors[0].split("/")
        require(len(parts) == 2 and all(ID.fullmatch(part) for part in parts), "Invalid cursor.")
        after = tuple(parts)
    return fleet.exposures(caller, filters[0] if filters else None, limit, after)


def route_for(method, path):
    route = ROUTES.get((method, path))
    if route is not None:
        return (*route, "")
    segments = path.split("/")
    if len(segments) in (3, 4) and segments[1] in ("deployments", "advisories") and segments[2]:
        identifier, segments[2] = unquote(segments[2]), "{id}"
        route = ROUTES.get((method, "/".join(segments)))
        if route is not None:
            return (*route, identifier)
    raise not_found()


def request_key(headers):
    keys = headers.get_all("Idempotency-Key", [])
    if len(keys) == 1:
        key = keys[0]
        if 1 <= len(key) <= 200 and "\r" not in key and "\n" not in key:
            return key
    return None


class Service:
    def __init__(self, state_path):
        self.lock = Lock()
        self.journal = Journal(state_path)
        self.fleet = self.journal.load()

    def replace(self, setup, records, fleet):
        with self.lock:
            self.journal.replace(setup, records)
            self.fleet = fleet
        return 204, None

    def dispatch(self, method, uri, headers, raw):
        path, _, query = uri.partition("?")
        if (method, path) == ("GET", "/health"):
            return 200, {"status": "ok"}
        if (method, path) == ("GET", "/_test/export"):
            return 200, self.journal.export()
        if (method, path) == ("POST", "/_test/reset"):
            setup = self.body(raw)
            reset_body(setup)
            return self.replace(setup, (), Fleet(setup))
        if (method, path) == ("POST", "/_test/import"):
            setup, records, fleet = restore(self.body(raw))
            return self.replace(setup, records, fleet)

        with self.lock:
            return self.authenticated(method, path, query, headers, raw)

    @staticmethod
    def body(raw):
        require(raw is not None, "The body must be valid JSON.")
        return decode_json(raw)

    def authenticated(self, method, path, query, headers, raw):
        fleet = self.fleet
        credentials = headers.get_all("Authorization", [])
        caller = None
        if len(credentials) == 1:
            scheme, separator, token = credentials[0].partition(" ")
            if separator and scheme.lower() == "bearer":
                caller = fleet.callers.get(token)
        if caller is None:
            raise APIError(401, "unauthenticated", "A current bearer token is required.")
        operation, roles, identifier = route_for(method, path)
        if method == "POST":
            return self.mutate(caller, operation, roles, identifier, headers, raw)

        target = self.resolve(caller, operation, roles, identifier)
        if operation == "deployment":
            return 200, {"deployment": target.view()}
        if operation == "advisory":
            return 200, {"advisory": target.record}
        if operation == "exposures":
            return 200, exposure_query(fleet, caller, query)
        if operation == "summary":
            return 200, fleet.summary()
        raise AssertionError(operation)

    def resolve(self, caller, operation, roles, identifier):
        if caller[0] not in roles:
            raise APIError(403, "forbidden", "This caller cannot use the endpoint.")

        if operation in ("deployment", "scans", "changes"):
            return self.fleet.deployment(identifier, caller)
        if operation in ("advisory", "exploited"):
            target = self.fleet.advisories.get(identifier)
            if target is None:
                raise not_found()
            return target
        return None

    def remember_refusal(self, caller, key, operation, identifier, raw, error):
        # Role, path and body errors still take precedence over key reuse.
        # Reserve an unused key without letting an early failure overwrite a receipt.
        if key is None or self.journal.previous(caller, key) is not None:
            return
        try:
            fingerprint = encode_json(self.body(raw))
        except (APIError, RecursionError):
            fingerprint = "unreadable" if raw is None else "invalid:" + sha256(raw).hexdigest()
        status, result = error.response()
        self.journal.append((*caller, key, operation, identifier, fingerprint, status, encode_json(result)))

    def mutate(self, caller, operation, roles, identifier, headers, raw):
        key = request_key(headers)
        try:
            target = self.resolve(caller, operation, roles, identifier)
            body = self.body(raw)
            mutation_body(operation, body)
            require(key is not None, "An Idempotency-Key of 1 to 200 characters is required.")
        except APIError as error:
            self.remember_refusal(caller, key, operation, identifier, raw, error)
            raise
        fingerprint = operation, identifier, encode_json(body)
        previous = self.journal.previous(caller, key)
        if previous is not None:
            if previous[:3] != fingerprint:
                raise conflict("idempotency_key_reuse", "The key belongs to a different request.")
            return previous[3], decode_json(previous[4].encode())

        try:
            status, result = self.fleet.decide(operation, target, body)
        except APIError as error:
            status, result = error.response()
        self.journal.append((*caller, key, *fingerprint, status, encode_json(result)))
        if status in (200, 201):
            self.fleet.apply(operation, identifier, body, result)
        return status, result


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        self.request.settimeout(10)
        super().setup()

    def read_body(self):
        encoding = self.headers.get("Transfer-Encoding")
        lengths = self.headers.get_all("Content-Length", [])
        if encoding is not None:
            if encoding.lower() != "chunked" or lengths:
                return None
            return self.read_chunks()
        if not lengths:
            return b""
        length = lengths[0]
        if len(lengths) != 1 or not length.isascii() or not length.isdecimal():
            return None
        size = int(length)
        if size > sys.maxsize:
            return None
        raw = self.rfile.read(size)
        return raw if len(raw) == size else None

    def read_chunks(self):
        data = bytearray()
        while True:
            line = self.rfile.readline(8192)
            if not line.endswith(b"\r\n"):
                return None
            size_text = line[:-2].split(b";", 1)[0]
            if not size_text or any(char not in b"0123456789abcdefABCDEF" for char in size_text):
                return None
            size = int(size_text, 16)
            if size > sys.maxsize:
                return None
            if size == 0:
                while (trailer := self.rfile.readline(8192)) != b"\r\n":
                    if not trailer.endswith(b"\r\n"):
                        return None
                return bytes(data)
            chunk = self.rfile.read(size)
            if len(chunk) != size or self.rfile.read(2) != b"\r\n":
                return None
            data.extend(chunk)

    def serve(self):
        try:
            raw = self.read_body() if self.command == "POST" else b""
            status, response = self.server.service.dispatch(self.command, self.path, self.headers, raw)
        except APIError as error:
            status, response = error.response()
        encoded = b"" if response is None else encode_json(response).encode("ascii")
        self.send_response(status)
        if response is not None:
            self.send_header("Content-Type", "application/json")
        if status != 204:
            self.send_header("Content-Length", str(len(encoded)))
        self.end_headers()
        if encoded:
            self.wfile.write(encoded)

    do_GET = serve
    do_POST = serve

    def log_message(self, *_):
        # Requests may carry credentials or state snapshots.
        pass


class Server(ThreadingHTTPServer):
    request_queue_size = 128


def main():
    state_path = os.environ.get("EXPOSURE_DB", "/data/exposure.sqlite3")
    port = int(os.environ.get("PORT", "8080"))
    service = Service(state_path)
    with Server(("0.0.0.0", port), Handler) as server:
        server.service = service
        server.serve_forever()


if __name__ == "__main__":
    main()
