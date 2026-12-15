from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from itertools import accumulate
from operator import itemgetter

from validation import APIError, VERSION_BASE, version_number


MUTATION_ROLES = {
    "releases": "feed", "advisories": "feed", "exploited": "feed", "scans": "scanner",
    "changes": "ops", "tokens": "ops", "plans": "ops",
}
TARGETED_MUTATIONS = {"exploited", "scans", "changes"}


def not_found():
    return APIError(404, "not_found", "The requested resource was not found.")


def conflict(code, message):
    return APIError(409, code, message)


def forbidden():
    return APIError(403, "forbidden", "This caller cannot use the endpoint.")


@dataclass
class Deployment:
    info: dict
    packages: dict = field(default_factory=dict)
    opened: dict = field(default_factory=dict)
    overdue_cache: dict = field(default_factory=dict)
    last_scan_day: int | None = None

    def view(self, changes=None, packages=None, scan_day=None):
        if packages is None:
            packages = [
                {"package": package, "version": version}
                for package, version in sorted(self.packages.items())
            ]
        return {
            **self.info,
            **(changes or {}),
            "packages": packages,
            "last_scan_day": self.last_scan_day if scan_day is None else scan_day,
        }

    def overdue(self, package, opened, day, advisories):
        cached = self.overdue_cache.get(package)
        if cached is not None:
            since, until, overdue = cached
            if day >= since and (until is None or day < until):
                return overdue

        overdue = set()
        next_change = None
        for aid in opened:
            first_overdue_day = self.opened[aid] + advisories[aid].fix_interval + 1
            if day >= first_overdue_day:
                overdue.add(aid)
            elif next_change is None or first_overdue_day < next_change:
                next_change = first_overdue_day
        result = frozenset(overdue)
        self.overdue_cache[package] = day, next_change, result
        return result


class Advisory:
    def __init__(self, record):
        self.record = record
        self.severity = record["severity"]
        self.exploited_day = record["exploited_day"]
        if self.severity >= 90:
            self.fix_interval = 7
        elif self.severity >= 70:
            self.fix_interval = 30
        elif self.severity >= 40:
            self.fix_interval = 90
        else:
            self.fix_interval = 180

        # Merge overlapping intervals so each advisory contributes at most once.
        bounds = sorted(
            (
                0 if item["introduced"] is None else version_number(item["introduced"]),
                VERSION_BASE**3 if item["fixed"] is None else version_number(item["fixed"]),
            )
            for item in record["ranges"]
        )
        self.bounds = []
        for start, end in bounds:
            if self.bounds and start <= self.bounds[-1][1]:
                previous_start, previous_end = self.bounds[-1]
                self.bounds[-1] = (previous_start, max(previous_end, end))
            elif start < end:
                self.bounds.append((start, end))

    def affects(self, version):
        return any(start <= version < end for start, end in self.bounds)

    def base_weight(self, day):
        exploited = self.exploited_day is not None and self.exploited_day <= day
        return self.severity * (10 if exploited else 1)


class PackageOptions:
    def __init__(self, releases, advisories, day):
        self.versions = sorted(releases, key=version_number)
        numbers = list(map(version_number, self.versions))
        self.positions = {version: index for index, version in enumerate(self.versions)}
        self.weights = {aid: advice.base_weight(day) for aid, advice in advisories.items()}
        self.intervals = {}
        base_delta = [0] * (len(numbers) + 1)
        for aid, advice in advisories.items():
            intervals = [
                (bisect_left(numbers, low), bisect_left(numbers, high))
                for low, high in advice.bounds
            ]
            self.intervals[aid] = intervals
            for low, high in intervals:
                base_delta[low] += self.weights[aid]
                base_delta[high] -= self.weights[aid]
        self.risk_by_version = list(accumulate(base_delta))

    def best_upgrade(self, version, opened, overdue):
        current = self.positions[version]
        if current == len(self.versions) - 1:
            return None

        # Scan the newer versions once, using boundaries to update the aggregate
        # coverage count and the extra weight of exposures that stay overdue.
        count_delta = [0] * (len(self.versions) + 1)
        overdue_delta = [0] * len(count_delta)
        current_risk = self.risk_by_version[current]
        for aid in opened:
            extra = 4 * self.weights[aid] if aid in overdue else 0
            current_risk += extra
            for low, high in self.intervals[aid]:
                count_delta[low] += 1
                count_delta[high] -= 1
                overdue_delta[low] += extra
                overdue_delta[high] -= extra

        best = None
        covered_count = retained_overdue_weight = 0
        for index in range(len(self.versions)):
            covered_count += count_delta[index]
            retained_overdue_weight += overdue_delta[index]
            closed = len(opened) - covered_count
            if index > current and closed:
                reduction = current_risk - self.risk_by_version[index] - retained_overdue_weight
                score = (reduction, closed, -index)
                if best is None or score > best:
                    best = score
        if best is None:
            return None
        reduction, closed, negative_index = best
        return reduction, closed, self.versions[-negative_index]


class Fleet:
    def __init__(self, setup):
        self.day = 0
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.releases = defaultdict(set)
        self.advisories = {}
        self.package_advisories = defaultdict(dict)
        self.affected_cache = defaultdict(dict)
        self.upgrade_options = {}
        self.planned_days = set()
        self.cached_summary = None
        if setup is not None:
            self.tokens = {(role, ""): setup[role + "_token"] for role in ("feed", "scanner", "ops")}
            self.tokens.update({("team", team["team_id"]): team["token"] for team in setup["teams"]})
            self.deployments = {
                row["deployment_id"]: Deployment(row) for row in setup["deployments"]
            }
            self.used_tokens = set(self.tokens.values())
        self.callers = {token: caller for caller, token in self.tokens.items()}
        self.deployment_order = sorted(self.deployments)

    def deployment(self, deployment_id, caller):
        deployment = self.deployments.get(deployment_id)
        if deployment is None or caller[0] == "team" and deployment.info["team_id"] != caller[1]:
            raise not_found()
        return deployment

    def advisory(self, advisory_id):
        advisory = self.advisories.get(advisory_id)
        if advisory is None:
            raise not_found()
        return advisory

    def mutation_target(self, caller, operation, identifier):
        if caller[0] != MUTATION_ROLES[operation]:
            raise forbidden()
        if operation in ("scans", "changes"):
            return self.deployment(identifier, caller)
        if operation == "exploited":
            return self.advisory(identifier)
        return None

    def affected(self, package, version):
        if version is None:
            return frozenset()
        cached = self.affected_cache[package]
        if version not in cached:
            number = version_number(version)
            cached[version] = frozenset(
                aid for aid, advisory in self.package_advisories[package].items()
                if advisory.affects(number)
            )
        return cached[version]

    def apply_scan(self, deployment, packages, day):
        previous = deployment.packages
        for package in previous.keys() | packages.keys():
            old, new = previous.get(package), packages.get(package)
            if old != new:
                before, after = self.affected(package, old), self.affected(package, new)
                if before != after:
                    deployment.overdue_cache.pop(package, None)
                    for aid in before - after:
                        del deployment.opened[aid]
                    deployment.opened.update(dict.fromkeys(after - before, day))
        deployment.packages = packages
        deployment.last_scan_day = day

    def decide(self, operation, target, body):
        day = body["day"]
        if day < self.day:
            raise conflict("stale_time", "The day precedes the highest accepted day.")

        if operation == "releases":
            if body["version"] in self.releases.get(body["package"], ()):
                raise conflict("already_released", "That package version has been released.")
            return 201, {"release": body}
        if operation == "advisories":
            if body["advisory_id"] in self.advisories:
                raise conflict("already_exists", "That advisory already exists.")
            record = {key: value for key, value in body.items() if key != "day"}
            return 201, {"advisory": {**record, "published_day": day, "exploited_day": None}}
        if operation == "exploited":
            if target.exploited_day is not None:
                raise conflict("already_exploited", "That advisory has been flagged.")
            return 200, {"advisory": {**target.record, "exploited_day": day}}
        if operation == "scans":
            packages = body["packages"]
            if any(item["version"] not in self.releases.get(item["package"], ()) for item in packages):
                raise conflict("unknown_release", "The scan names an unreleased package version.")
            return 200, {
                "deployment": target.view(packages=sorted(packages, key=itemgetter("package")), scan_day=day),
            }
        if operation == "changes":
            changes = {key: value for key, value in body.items() if key != "day"}
            return 200, {"deployment": target.view(changes=changes)}
        if operation == "tokens":
            caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            if caller not in self.tokens:
                raise not_found()
            if body["token"] in self.used_tokens:
                raise conflict("token_taken", "That token has already been assigned.")
            return 200, {"token": {key: value for key, value in body.items() if key != "token"}}
        if operation == "plans":
            if day in self.planned_days:
                raise conflict("already_planned", "A plan already exists for that day.")
            return 201, {"plan": {**body, "upgrades": self.plan(day, body["slots"])}}
        raise AssertionError(operation)

    def apply(self, operation, identifier, body, result):
        day = body["day"]
        if operation == "releases":
            self.releases[body["package"]].add(body["version"])
            self.upgrade_options.pop(body["package"], None)
        elif operation in ("advisories", "exploited"):
            record = result["advisory"]
            aid, package = record["advisory_id"], record["package"]
            advisory = Advisory(record)
            self.advisories[aid] = self.package_advisories[package][aid] = advisory
            self.upgrade_options.pop(package, None)
            if operation == "advisories":
                self.affected_cache.pop(package, None)
                for deployment in self.deployments.values():
                    version = deployment.packages.get(package)
                    if version is not None and advisory.affects(version_number(version)):
                        deployment.opened[aid] = day
                        deployment.overdue_cache.pop(package, None)
        elif operation == "scans":
            packages = {item["package"]: item["version"] for item in body["packages"]}
            self.apply_scan(self.deployments[identifier], packages, day)
        elif operation == "changes":
            deployment = self.deployments[identifier]
            deployment.info = {
                **deployment.info,
                **{key: value for key, value in body.items() if key != "day"},
            }
        elif operation == "tokens":
            caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            token = body["token"]
            del self.callers[self.tokens[caller]]
            self.tokens[caller] = token
            self.callers[token] = caller
            self.used_tokens.add(token)
        elif operation == "plans":
            self.planned_days.add(day)
        self.day = day
        self.cached_summary = None

    def exposures(self, caller, deployment_id, limit, after):
        items = []
        identifiers = (deployment_id,) if deployment_id is not None else self.deployment_order
        for did in identifiers:
            if did < after[0]:
                continue
            deployment = self.deployments[did]
            if caller[0] == "team" and deployment.info["team_id"] != caller[1]:
                continue
            for aid in sorted(deployment.opened):
                if (did, aid) <= after:
                    continue
                if len(items) == limit:
                    return {"exposures": items, "has_more": True}
                advisory = self.advisories[aid]
                package = advisory.record["package"]
                opened_day = deployment.opened[aid]
                fix_by = opened_day + advisory.fix_interval
                items.append({
                    "deployment_id": did, "advisory_id": aid, "package": package,
                    "version": deployment.packages[package],
                    "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": advisory.exploited_day is not None,
                    "overdue": self.day > fix_by,
                })
        return {"exposures": items, "has_more": False}

    def summary(self):
        if self.cached_summary is not None:
            return self.cached_summary
        open_count = overdue_count = exploited_count = risk = 0
        # Reuse advisory attributes across deployments in this snapshot.
        attributes = {
            aid: (self.day - advisory.fix_interval, advisory.exploited_day is not None,
                  advisory.base_weight(self.day))
            for aid, advisory in self.advisories.items()
        }
        for deployment in self.deployments.values():
            open_count += len(deployment.opened)
            subtotal = 0
            for aid, opened in deployment.opened.items():
                cutoff, exploited, weight = attributes[aid]
                overdue = opened < cutoff
                overdue_count += overdue
                exploited_count += exploited
                subtotal += weight * (5 if overdue else 1)
            risk += subtotal * deployment.info["criticality"]
        self.cached_summary = {
            "day": self.day, "open_exposures": open_count, "overdue": overdue_count,
            "exploited_open": exploited_count, "risk": risk,
        }
        return self.cached_summary

    def plan(self, day, slots):
        if slots == 0:
            return []

        candidates = []
        weekday = day % 7
        for did, deployment in self.deployments.items():
            if weekday not in deployment.info["windows"]:
                continue
            for package, version in deployment.packages.items():
                if len(self.releases[package]) < 2:
                    continue
                opened = self.affected(package, version)
                if not opened:
                    continue
                best_upgrade = self.upgrade_options.get(package)
                if best_upgrade is None:
                    options = PackageOptions(self.releases[package], self.package_advisories[package], day)
                    best_upgrade = lru_cache(maxsize=512)(options.best_upgrade)
                    self.upgrade_options[package] = best_upgrade
                overdue = deployment.overdue(package, opened, day, self.advisories)
                upgrade = best_upgrade(version, opened, overdue)
                if upgrade is not None:
                    reduction, closed, newer = upgrade
                    candidates.append((-reduction * deployment.info["criticality"], -closed,
                                       did, package, newer))
        candidates.sort()
        return [
            {"deployment_id": did, "package": package, "version": version}
            for _, _, did, package, version in candidates[:slots]
        ]
