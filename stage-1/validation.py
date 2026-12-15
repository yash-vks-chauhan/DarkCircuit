import json
import re
from functools import lru_cache


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION = re.compile(r"(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){2}")
VERSION_BASE = 10**9
SCANNED_PACKAGE_FIELDS = frozenset(("package", "version"))
CANONICAL_JSON = json.JSONEncoder(
    sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False,
)


class APIError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status = status
        self.code = code

    def response(self):
        return self.status, {"error": {"code": self.code, "message": str(self)}}


def require(condition, message):
    if not condition:
        raise APIError(422, "validation_failed", message)


def object_from_pairs(pairs):
    fields = dict(pairs)
    require(len(fields) == len(pairs), "Object fields must be unique.")
    return fields


def reject_constant(_):
    require(False, "Numbers must be finite.")


def decode_json(raw):
    try:
        return json.loads(
            raw.decode("utf-8") if isinstance(raw, bytes) else raw,
            object_pairs_hook=object_from_pairs,
            parse_constant=reject_constant,
        )
    except (ValueError, RecursionError):
        raise APIError(422, "validation_failed", "The body must be valid JSON.") from None


def encode_json(value):
    return CANONICAL_JSON.encode(value)


def fields(body, required, optional=()):
    require(type(body) is dict, "Expected an object.")
    required = frozenset(required)
    require(
        (required <= body.keys() <= required.union(optional)) if optional else body.keys() == required,
        "Object has missing or unknown fields.",
    )


def matches(value, pattern, field):
    require(type(value) is str and pattern.fullmatch(value), f"Invalid {field}.")


def integer(value, low, high, field):
    require(
        type(value) is int and value >= low and (high is None or value <= high),
        f"Invalid {field}.",
    )


def nonempty_text(value, field):
    require(type(value) is str and value, f"Invalid {field}.")


def array(value, field, low=0, high=None):
    require(
        type(value) is list and len(value) >= low and (high is None or len(value) <= high),
        f"Invalid {field}.",
    )


def version_number(version):
    major, minor, patch = map(int, version.split("."))
    return (major * VERSION_BASE + minor) * VERSION_BASE + patch


def windows(value):
    array(value, "windows", 1, 7)
    for weekday in value:
        integer(weekday, 0, 6, "window")
    require(len(set(value)) == len(value), "Windows must be unique.")


def reset_body(body):
    roles = ("feed_token", "scanner_token", "ops_token")
    fields(body, ("teams", "deployments", *roles))
    for field in roles:
        nonempty_text(body[field], field)
    tokens = [body[field] for field in roles]
    team_ids = set()
    array(body["teams"], "teams")
    for team in body["teams"]:
        fields(team, ("team_id", "token"))
        matches(team["team_id"], ID, "team_id")
        nonempty_text(team["token"], "token")
        require(team["team_id"] not in team_ids, "Team ids must be unique.")
        team_ids.add(team["team_id"])
        tokens.append(team["token"])
    require(len(set(tokens)) == len(tokens), "Tokens must be unique.")

    ids = set(team_ids)
    array(body["deployments"], "deployments")
    for deployment in body["deployments"]:
        fields(deployment, ("deployment_id", "team_id", "criticality", "windows"))
        matches(deployment["deployment_id"], ID, "deployment_id")
        matches(deployment["team_id"], ID, "team_id")
        require(deployment["deployment_id"] not in ids, "Ids must be unique.")
        require(deployment["team_id"] in team_ids, "Deployment must name a listed team.")
        ids.add(deployment["deployment_id"])
        integer(deployment["criticality"], 1, 5, "criticality")
        windows(deployment["windows"])


def advisories(body):
    fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"))
    matches(body["advisory_id"], ID, "advisory_id")
    matches(body["package"], PACKAGE, "package")
    integer(body["severity"], 0, 100, "severity")
    integer(body["likelihood"], 0, 1000, "likelihood")
    array(body["ranges"], "ranges", 1, 10)
    for interval in body["ranges"]:
        fields(interval, ("introduced", "fixed"))
        introduced, fixed = interval["introduced"], interval["fixed"]
        if introduced is not None:
            matches(introduced, VERSION, "introduced")
        if fixed is not None:
            matches(fixed, VERSION, "fixed")
        if introduced is not None and fixed is not None:
            require(
                version_number(introduced) < version_number(fixed),
                "The introduced version must be older than the fixed version.",
            )


@lru_cache(maxsize=4096)
def valid_package_version(package, version):
    return PACKAGE.fullmatch(package) is not None and VERSION.fullmatch(version) is not None


def scans(body):
    fields(body, ("day", "packages"))
    array(body["packages"], "packages")
    packages = set()
    for released in body["packages"]:
        fields(released, SCANNED_PACKAGE_FIELDS)
        package, version = released["package"], released["version"]
        if type(package) is not str or type(version) is not str or not valid_package_version(package, version):
            matches(package, PACKAGE, "package")
            matches(version, VERSION, "version")
        require(package not in packages, "Packages must be unique in a scan.")
        packages.add(package)


def mutation_body(operation, body):
    if operation == "releases":
        fields(body, ("day", "package", "version"))
        matches(body["package"], PACKAGE, "package")
        matches(body["version"], VERSION, "version")
    elif operation == "advisories":
        advisories(body)
    elif operation == "exploited":
        fields(body, ("day",))
    elif operation == "scans":
        scans(body)
    elif operation == "changes":
        fields(body, ("day",), ("criticality", "windows"))
        require(len(body) > 1, "A change needs criticality or windows.")
        if "criticality" in body:
            integer(body["criticality"], 1, 5, "criticality")
        if "windows" in body:
            windows(body["windows"])
    elif operation == "tokens":
        fields(body, ("day", "token"), ("role", "team_id"))
        require(len(body) == 3, "A new token must name one caller.")
        nonempty_text(body["token"], "token")
        if "role" in body:
            require(body["role"] in ("feed", "scanner"), "Invalid role.")
        else:
            matches(body["team_id"], ID, "team_id")
    elif operation == "plans":
        fields(body, ("day", "slots"))
        integer(body["slots"], 0, 1000, "slots")
    integer(body["day"], 0, None, "day")
