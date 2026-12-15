import json
import re

from versions import ECOSYSTEMS, package_key, version_key


ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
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


def ecosystem_fields(legacy):
    return () if legacy else ("ecosystem",)


def ecosystem_for(body):
    ecosystem = body.get("ecosystem", "plain")
    require(ecosystem in ECOSYSTEMS, "Invalid ecosystem.")
    return ecosystem


def validate_version(ecosystem, version, field="version"):
    require(type(version) is str and version_key(ecosystem, version) is not None, f"Invalid {field}.")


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


def range_bounds(ecosystem, interval):
    return tuple(version_key(ecosystem, interval[key]) if interval[key] is not None else None
                 for key in ("introduced", "fixed"))


def validate_range(ecosystem, interval):
    fields(interval, ("introduced", "fixed"))
    for key in ("introduced", "fixed"):
        version = interval[key]
        if version is not None:
            validate_version(ecosystem, version, key)
    introduced, fixed = range_bounds(ecosystem, interval)
    require(introduced is None or fixed is None or introduced < fixed,
            "The introduced version must be older than the fixed version.")


def advisories(body, stage):
    fields(body, ("day", "advisory_id", "package", "ranges", "severity", "likelihood"), ecosystem_fields(stage == 1))
    matches(body["advisory_id"], ID, "advisory_id")
    matches(body["package"], PACKAGE, "package")
    ecosystem = ecosystem_for(body)
    integer(body["severity"], 0, 100, "severity")
    integer(body["likelihood"], 0, 1000, "likelihood")
    array(body["ranges"], "ranges", 1, 10)
    for interval in body["ranges"]:
        validate_range(ecosystem, interval)


def release_requirements(body, ecosystem):
    requirements = body.get("requires", [])
    array(requirements, "requires", high=10)
    seen = {body["package"]}
    for requirement in requirements:
        fields(requirement, ("package", "range"))
        package = requirement["package"]
        matches(package, PACKAGE, "package")
        require(package not in seen, "A requirement must name a distinct package other than the release's own.")
        seen.add(package)
        validate_range(ecosystem, requirement["range"])


def scans(body, legacy):
    fields(body, ("day", "packages"))
    array(body["packages"], "packages")
    packages = set()
    for released in body["packages"]:
        fields(released, SCANNED_PACKAGE_FIELDS, ecosystem_fields(legacy))
        matches(released["package"], PACKAGE, "package")
        validate_version(ecosystem_for(released), released["version"])
        package = package_key(released)
        require(package not in packages, "Packages must be unique in a scan.")
        packages.add(package)


def mutation_body(operation, body, stage=4, ecosystem=None):
    if operation in ("releases", "yanks"):
        optional = ecosystem_fields(stage == 1)
        if operation == "releases" and stage >= 3:
            optional = (*optional, "requires")
        fields(body, ("day", "package", "version"), optional)
        matches(body["package"], PACKAGE, "package")
        ecosystem = ecosystem_for(body)
        validate_version(ecosystem, body["version"])
        if operation == "releases" and stage >= 3:
            release_requirements(body, ecosystem)
    elif operation == "advisories":
        advisories(body, stage)
    elif operation == "exploited":
        fields(body, ("day",), ("since",) if stage >= 4 else ())
        if "since" in body:
            integer(body["day"], 0, None, "day")
            integer(body["since"], 0, body["day"], "since")
    elif operation == "amendments":
        fields(body, ("day",), ("ranges", "severity"))
        require(len(body) > 1, "An amendment needs ranges or severity.")
        if "severity" in body:
            integer(body["severity"], 0, 100, "severity")
        if "ranges" in body:
            array(body["ranges"], "ranges", 1, 10)
            for interval in body["ranges"]:
                validate_range(ecosystem, interval)
    elif operation == "withdrawal":
        fields(body, ("day",))
    elif operation == "scans":
        scans(body, stage == 1)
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
    elif operation == "freezes":
        fields(body, ("day", "deployment_id", "from", "until"))
        matches(body["deployment_id"], ID, "deployment_id")
        integer(body["day"], 0, None, "day")
        integer(body["from"], body["day"], None, "from")
        integer(body["until"], body["from"], None, "until")
    elif operation == "acceptances":
        fields(body, ("day", "deployment_id", "advisory_id", "until"))
        matches(body["deployment_id"], ID, "deployment_id")
        matches(body["advisory_id"], ID, "advisory_id")
        integer(body["day"], 0, None, "day")
        integer(body["until"], body["day"], None, "until")
    integer(body["day"], 0, None, "day")
