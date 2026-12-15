import os
import sys
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Lock
from urllib.parse import parse_qs, unquote

from journal import EncodedExport, Journal, read_body, refusal_fingerprint, restore
from model import Fleet, conflict, forbidden, not_found
from validation import APIError, ID, decode_json, encode_json, mutation_body, require, reset_body
from versions import ECOSYSTEMS


sys.set_int_max_str_digits(0)

ROUTES = {
    ("GET", "/advisories/{id}"): "advisory",
    ("GET", "/deployments/{id}"): "deployment",
    ("GET", "/exposures"): "exposures",
    ("GET", "/summary"): "summary",
    ("POST", "/releases"): "releases",
    ("POST", "/yanks"): "yanks",
    ("POST", "/freezes"): "freezes",
    ("POST", "/advisories"): "advisories",
    ("POST", "/advisories/{id}/exploited"): "exploited",
    ("POST", "/advisories/{id}/amendments"): "amendments",
    ("POST", "/advisories/{id}/withdrawal"): "withdrawal",
    ("POST", "/acceptances"): "acceptances",
    ("POST", "/deployments/{id}/scans"): "scans",
    ("POST", "/deployments/{id}/changes"): "changes",
    ("POST", "/tokens"): "tokens",
    ("POST", "/plans"): "plans",
}
READ_ROLES = {
    "advisory": ("ops",), "deployment": ("team", "ops"),
    "exposures": ("team", "ops"), "summary": ("ops",),
}


@dataclass(frozen=True)
class Asset:
    content: bytes
    content_type: str


def dashboard_assets():
    directory = Path(__file__).resolve().parent
    return {
        path: Asset((directory / filename).read_bytes(), content_type)
        for path, filename, content_type in (
            ("/dashboard", "dashboard.html", "text/html; charset=utf-8"),
            ("/dashboard.css", "dashboard.css", "text/css; charset=utf-8"),
            ("/dashboard.js", "dashboard.js", "text/javascript; charset=utf-8"),
        )
    }


def as_of_day(fleet, params):
    values = params.get("as_of")
    if values is None:
        return fleet.day
    require(len(values) == 1 and values[0].isascii() and values[0].isdecimal(), "Invalid as_of day.")
    day = int(values[0])
    require(fleet.history_floor <= day <= fleet.day, "Invalid as_of day.")
    return day


def knowledge_day(fleet, params, day):
    values = params.get("known")
    if values is None:
        return fleet.day
    require("as_of" in params, "known requires as_of.")
    require(len(values) == 1 and values[0].isascii() and values[0].isdecimal(), "Invalid known day.")
    known = int(values[0])
    require(max(day, fleet.upgrade_floor) <= known <= fleet.day, "Invalid known day.")
    return known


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
    ecosystems = params.get("ecosystem")
    ecosystem = None
    if ecosystems is not None:
        require(len(ecosystems) == 1 and ecosystems[0] in ECOSYSTEMS, "Invalid ecosystem.")
        ecosystem = ecosystems[0]
    day = as_of_day(fleet, params)
    known = knowledge_day(fleet, params, day)
    return fleet.exposures(caller, filters[0] if filters else None, limit, after, ecosystem, day, known)


def route_for(method, path):
    segments = path.split("/")
    if len(segments) in (3, 4) and segments[1] in ("deployments", "advisories") and segments[2]:
        identifier, segments[2] = unquote(segments[2]), "{id}"
        route = ROUTES.get((method, "/".join(segments)))
        if route is not None:
            return route, identifier
    route = ROUTES.get((method, path))
    if route is not None:
        return route, ""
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
        self.dashboard = dashboard_assets()

    def replace(self, setup, records, fleet, legacy_requests=0, prior_requests=0, pre_revision_requests=0):
        with self.lock:
            self.journal.replace(setup, records, legacy_requests, prior_requests, pre_revision_requests)
            self.fleet = fleet
        return 204, None

    def dispatch(self, method, uri, headers, raw):
        path, _, query = uri.partition("?")
        if (method, path) == ("GET", "/health"):
            return 200, {"status": "ok"}
        if method == "GET" and path in self.dashboard:
            return 200, self.dashboard[path]
        if (method, path) == ("GET", "/_test/export"):
            return 200, self.journal.export()
        if (method, path) == ("POST", "/_test/reset"):
            setup = read_body(raw)
            reset_body(setup)
            return self.replace(setup, (), Fleet(setup))
        if (method, path) == ("POST", "/_test/import"):
            return self.replace(*restore(read_body(raw)))

        with self.lock:
            return self.authenticated(method, path, query, headers, raw)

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
        operation, identifier = route_for(method, path)
        if method == "POST":
            return self.mutate(caller, operation, identifier, headers, raw)

        if caller[0] not in READ_ROLES[operation]:
            raise forbidden()
        if operation == "deployment":
            deployment = fleet.deployment(identifier, caller)
            day = as_of_day(fleet, parse_qs(query, keep_blank_values=True))
            snapshot = deployment if day == fleet.day else deployment.at_day(day)
            return 200, {"deployment": snapshot.view()}
        if operation == "advisory":
            return 200, {"advisory": fleet.advisory(identifier).record}
        if operation == "exposures":
            return 200, exposure_query(fleet, caller, query)
        if operation == "summary":
            params = parse_qs(query, keep_blank_values=True)
            day = as_of_day(fleet, params)
            return 200, fleet.summary(day, knowledge_day(fleet, params, day))
        raise AssertionError(operation)

    def remember_refusal(self, caller, key, operation, identifier, raw, error):
        # Role, path and body errors still take precedence over key reuse.
        # Reserve an unused key without letting an early failure overwrite a receipt.
        if key is None:
            return error.response()
        fingerprint = refusal_fingerprint(raw)
        previous = self.journal.previous(caller, key)
        if previous is not None:
            if previous[:3] == (operation, identifier, fingerprint):
                return previous[3], decode_json(previous[4])
            return error.response()
        status, result = error.response()
        self.journal.append((*caller, key, operation, identifier, fingerprint, status, encode_json(result)))
        return status, result

    def mutate(self, caller, operation, identifier, headers, raw):
        key = request_key(headers)
        try:
            target = self.fleet.mutation_target(caller, operation, identifier)
            body = read_body(raw)
            mutation_body(operation, body, ecosystem=target.package[0] if operation == "amendments" else None)
            require(key is not None, "An Idempotency-Key of 1 to 200 characters is required.")
        except APIError as error:
            return self.remember_refusal(caller, key, operation, identifier, raw, error)
        fingerprint = operation, identifier, encode_json(body)
        previous = self.journal.previous(caller, key)
        if previous is not None:
            if previous[:3] != fingerprint:
                raise conflict("idempotency_key_reuse", "The key belongs to a different request.")
            return previous[3], decode_json(previous[4])

        try:
            status, result = self.fleet.decide(operation, target, body, caller)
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
        content_type = "application/json"
        if isinstance(response, Asset):
            parts = (response.content,)
            content_type = response.content_type
        elif isinstance(response, EncodedExport):
            parts = response.parts
        else:
            parts = () if response is None else (encode_json(response).encode("ascii"),)
        self.send_response(status)
        self.send_header("Cache-Control", "no-store")
        if response is not None:
            self.send_header("Content-Type", content_type)
        if status != 204:
            self.send_header("Content-Length", str(sum(map(len, parts))))
        self.end_headers()
        for part in parts:
            self.wfile.write(part)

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
