from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from heapq import heapify, heappop, heappush
from itertools import accumulate

from dependencies import DependencyPlanner, provenance
from validation import APIError, range_bounds
from versions import package_fields, package_key, version_key


MUTATION_ROLES = {
    "releases": ("feed",), "yanks": ("feed",), "advisories": ("feed",),
    "exploited": ("feed",), "scans": ("scanner",), "changes": ("ops",),
    "tokens": ("ops",), "plans": ("ops",), "freezes": ("team", "ops"),
}
TARGETED_MUTATIONS = {"exploited", "scans", "changes"}


def not_found():
    return APIError(404, "not_found", "The requested resource was not found.")


def conflict(code, message):
    return APIError(409, code, message)


def forbidden():
    return APIError(403, "forbidden", "This caller cannot use the endpoint.")


@dataclass
class DeploymentState:
    info: dict
    packages: dict = field(default_factory=dict)
    opened: dict = field(default_factory=dict)
    last_scan_day: int | None = None

    def view(self, changes=None, packages=None, scan_day=None):
        if packages is None:
            packages = [
                {**package_fields(package), "version": version}
                for package, version in sorted(self.packages.items())
            ]
        return {
            **self.info,
            **(changes or {}),
            "packages": packages,
            "last_scan_day": self.last_scan_day if scan_day is None else scan_day,
        }


@dataclass
class Deployment(DeploymentState):
    overdue_cache: dict = field(default_factory=dict)
    freezes: list = field(default_factory=list)
    history_days: list = field(default_factory=list)
    history: list = field(default_factory=list)

    def record(self, day):
        # These mappings are replaced on writes, so snapshots can share them.
        state = DeploymentState(self.info, self.packages, self.opened, self.last_scan_day)
        if self.history_days and self.history_days[-1] == day:
            self.history[-1] = state
        else:
            self.history_days.append(day)
            self.history.append(state)

    def at_day(self, day):
        return self.history[bisect_right(self.history_days, day) - 1]

    def schedule_freeze(self, start, end):
        merged = []
        for low, high in sorted([*self.freezes, (start, end)]):
            if merged and low <= merged[-1][1] + 1:
                merged[-1] = merged[-1][0], max(high, merged[-1][1])
            else:
                merged.append((low, high))
        self.freezes = merged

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
        self.package = package_key(record)
        self.record = {**record, **package_fields(self.package)}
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
        ecosystem = self.package[0]
        bounds = (range_bounds(ecosystem, item) for item in record["ranges"])
        self.bounds = []
        for start, end in sorted(bounds, key=lambda bound: (bound[0] is not None, bound[0])):
            if self.bounds:
                previous_start, previous_end = self.bounds[-1]
                if previous_end is None:
                    break
                if start is None or start <= previous_end:
                    self.bounds[-1] = previous_start, None if end is None else max(previous_end, end)
                    continue
            self.bounds.append((start, end))

    def affects(self, version):
        return any((start is None or start <= version) and (end is None or version < end)
                   for start, end in self.bounds)

    def base_weight(self, day):
        exploited = self.exploited_day is not None and self.exploited_day <= day
        return self.severity * (10 if exploited else 1)


class PackageOptions:
    def __init__(self, releases, yanked, advisories, day):
        numbers = sorted(releases)
        self.versions = [releases[number] for number in numbers]
        self.positions = {number: index for index, number in enumerate(numbers)}
        self.available = [number not in yanked for number in numbers]
        self.weights = {aid: advice.base_weight(day) for aid, advice in advisories.items()}
        self.intervals = {}
        base_delta = [0] * (len(numbers) + 1)
        for aid, advice in advisories.items():
            intervals = [
                (0 if low is None else bisect_left(numbers, low),
                 len(numbers) if high is None else bisect_left(numbers, high))
                for low, high in advice.bounds
            ]
            self.intervals[aid] = intervals
            for low, high in intervals:
                base_delta[low] += self.weights[aid]
                base_delta[high] -= self.weights[aid]
        self.risk_by_version = list(accumulate(base_delta))

    def upgrades(self, version, opened, overdue, plain):
        current = self.positions[version]
        if current == len(self.versions) - 1:
            return ()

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

        choices = []
        best = None
        covered_count = retained_overdue_weight = 0
        for index in range(len(self.versions)):
            covered_count += count_delta[index]
            retained_overdue_weight += overdue_delta[index]
            closed = len(opened) - covered_count
            if index > current and closed and self.available[index]:
                reduction = current_risk - self.risk_by_version[index] - retained_overdue_weight
                if plain:
                    score = (reduction, closed, -index)
                    if best is None or score > best:
                        best = score
                else:
                    choices.append((index, reduction, closed))
        if best is not None:
            reduction, closed, negative_index = best
            return ((-negative_index, reduction, closed),)
        return tuple(choices)


def slot_candidates(candidates, assigned, package):
    candidates = [entry for entry in candidates if (entry[0], package) not in assigned]
    if not candidates:
        return (), ()
    members = [entry for entry in candidates if entry[1] >= 0]
    if not members:
        members = [min(candidates, key=lambda entry: (-entry[1], -entry[2], entry[0]))]
    priority = (-sum(entry[1] for entry in members), -sum(entry[2] for entry in members),
                members[0][0])
    return priority, members


class Fleet:
    def __init__(self, setup, prior_requests=0):
        self.day = 0
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.releases = defaultdict(dict)
        self.requirements = {}
        self.provenance = lru_cache(maxsize=1024)(lambda packages: provenance(packages, self.requirements))
        self.yanked = defaultdict(set)
        self.advisories = {}
        self.package_advisories = defaultdict(dict)
        self.affected_cache = defaultdict(dict)
        self.upgrade_options = {}
        self.planned_days = set()
        self.summaries = {}
        self.history_floor = None
        if setup is not None:
            self.tokens = {(role, ""): setup[role + "_token"] for role in ("feed", "scanner", "ops")}
            self.tokens.update({("team", team["team_id"]): team["token"] for team in setup["teams"]})
            self.deployments = {
                row["deployment_id"]: Deployment(row) for row in setup["deployments"]
            }
            self.used_tokens = set(self.tokens.values())
        self.callers = {token: caller for caller, token in self.tokens.items()}
        self.deployment_order = sorted(self.deployments)
        if prior_requests == 0:
            self.start_history()

    def start_history(self):
        self.history_floor = self.day
        for deployment in self.deployments.values():
            deployment.record(self.day)

    def record(self, deployment, day):
        if self.history_floor is not None:
            deployment.record(day)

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
        if caller[0] not in MUTATION_ROLES[operation]:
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
        number = version_key(package[0], version)
        if number not in cached:
            cached[number] = frozenset(
                aid for aid, advisory in self.package_advisories[package].items()
                if advisory.affects(number)
            )
        return cached[number]

    def apply_scan(self, deployment, packages, day):
        previous = deployment.packages
        opened = deployment.opened
        for package in previous.keys() | packages.keys():
            old, new = previous.get(package), packages.get(package)
            if old != new:
                before, after = self.affected(package, old), self.affected(package, new)
                if before != after:
                    if opened is deployment.opened:
                        opened = opened.copy()
                    deployment.overdue_cache.pop(package, None)
                    for aid in before - after:
                        del opened[aid]
                    opened.update(dict.fromkeys(after - before, day))
        deployment.opened = opened
        if previous != packages:
            deployment.packages = packages
        deployment.last_scan_day = day
        self.record(deployment, day)

    def decide(self, operation, target, body, caller, stage=3):
        day = body["day"]
        if day < self.day:
            raise conflict("stale_time", "The day precedes the highest accepted day.")

        if operation in ("releases", "yanks"):
            package = package_key(body)
            number = version_key(package[0], body["version"])
            released = self.releases.get(package, {}).get(number)
            if operation == "releases":
                if released is not None:
                    raise conflict("already_released", "That package version has been released.")
                record = {**body, **package_fields(package)}
                if stage >= 3:
                    record.setdefault("requires", [])
                return 201, {"release": record}
            if released is None:
                raise conflict("unknown_release", "The yank names an unreleased package version.")
            if number in self.yanked.get(package, ()):
                raise conflict("already_yanked", "That package version has been yanked.")
            return 200, {"yank": {**package_fields(package), "version": released, "day": day}}
        if operation == "advisories":
            if body["advisory_id"] in self.advisories:
                raise conflict("already_exists", "That advisory already exists.")
            record = {key: value for key, value in body.items() if key != "day"}
            return 201, {"advisory": {**record, **package_fields(package_key(body)),
                                      "published_day": day, "exploited_day": None}}
        if operation == "exploited":
            if target.exploited_day is not None:
                raise conflict("already_exploited", "That advisory has been flagged.")
            return 200, {"advisory": {**target.record, "exploited_day": day}}
        if operation == "scans":
            packages = []
            for item in sorted(body["packages"], key=package_key):
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
                    raise conflict("unknown_release", "The scan names an unreleased package version.")
                packages.append({**item, **package_fields(package)})
            return 200, {
                "deployment": target.view(packages=packages, scan_day=day),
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
            planner = self.plan if stage >= 3 else self.plan_independent_upgrades
            return 201, {"plan": {**body, "upgrades": planner(day, body["slots"])}}
        if operation == "freezes":
            self.deployment(body["deployment_id"], caller)
            return 201, {"freeze": body}
        raise AssertionError(operation)

    def apply(self, operation, identifier, body, result):
        day = body["day"]
        if operation in ("releases", "yanks"):
            package = package_key(body)
            number = version_key(package[0], body["version"])
            if operation == "releases":
                self.releases[package][number] = body["version"]
                if body.get("requires"):
                    ecosystem = package[0]
                    self.requirements[package, number] = {
                        (ecosystem, requirement["package"]): range_bounds(ecosystem, requirement["range"])
                        for requirement in body["requires"]
                    }
            else:
                self.yanked[package].add(number)
            self.upgrade_options.pop(package, None)
        elif operation in ("advisories", "exploited"):
            record = result["advisory"]
            advisory = Advisory(record)
            aid, package = record["advisory_id"], advisory.package
            self.advisories[aid] = self.package_advisories[package][aid] = advisory
            self.upgrade_options.pop(package, None)
            if operation == "advisories":
                self.affected_cache.pop(package, None)
                for deployment in self.deployments.values():
                    version = deployment.packages.get(package)
                    if version is not None and advisory.affects(version_key(package[0], version)):
                        deployment.opened = {**deployment.opened, aid: day}
                        deployment.overdue_cache.pop(package, None)
                        self.record(deployment, day)
        elif operation == "scans":
            packages = {package_key(item): item["version"] for item in body["packages"]}
            self.apply_scan(self.deployments[identifier], packages, day)
        elif operation == "changes":
            deployment = self.deployments[identifier]
            deployment.info = {
                **deployment.info,
                **{key: value for key, value in body.items() if key != "day"},
            }
            self.record(deployment, day)
        elif operation == "tokens":
            caller = ("team", body["team_id"]) if "team_id" in body else (body["role"], "")
            token = body["token"]
            del self.callers[self.tokens[caller]]
            self.tokens[caller] = token
            self.callers[token] = caller
            self.used_tokens.add(token)
        elif operation == "plans":
            self.planned_days.add(day)
        elif operation == "freezes":
            self.deployments[body["deployment_id"]].schedule_freeze(body["from"], body["until"])
        self.day = day
        self.summaries.pop(day, None)

    def exposures(self, caller, deployment_id, limit, after, ecosystem, day):
        items = []
        identifiers = (deployment_id,) if deployment_id is not None else self.deployment_order
        for did in identifiers:
            if did < after[0]:
                continue
            live = self.deployments[did]
            deployment = live if day == self.day else live.at_day(day)
            if caller[0] == "team" and deployment.info["team_id"] != caller[1]:
                continue
            via = None
            for aid in sorted(deployment.opened):
                if (did, aid) <= after:
                    continue
                advisory = self.advisories[aid]
                package = advisory.package
                if ecosystem is not None and package[0] != ecosystem:
                    continue
                if len(items) == limit:
                    return {"exposures": items, "has_more": True}
                opened_day = deployment.opened[aid]
                fix_by = opened_day + advisory.fix_interval
                if via is None:
                    via = self.provenance(tuple(sorted(deployment.packages.items())))
                items.append({
                    "deployment_id": did, "advisory_id": aid, **package_fields(package),
                    "version": deployment.packages[package],
                    "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": advisory.exploited_day is not None and advisory.exploited_day <= day,
                    "overdue": day > fix_by, "via": via[package],
                })
        return {"exposures": items, "has_more": False}

    def summary(self, day):
        if day in self.summaries:
            return self.summaries[day]
        open_count = overdue_count = exploited_count = risk = 0
        # Reuse advisory attributes across deployments in this snapshot.
        attributes = {
            aid: (day - advisory.fix_interval,
                  advisory.exploited_day is not None and advisory.exploited_day <= day,
                  advisory.base_weight(day))
            for aid, advisory in self.advisories.items()
        }
        for live in self.deployments.values():
            deployment = live if day == self.day else live.at_day(day)
            open_count += len(deployment.opened)
            subtotal = 0
            for aid, opened in deployment.opened.items():
                cutoff, exploited, weight = attributes[aid]
                overdue = opened < cutoff
                overdue_count += overdue
                exploited_count += exploited
                subtotal += weight * (5 if overdue else 1)
            risk += subtotal * deployment.info["criticality"]
        summary = {
            "day": day, "open_exposures": open_count, "overdue": overdue_count,
            "exploited_open": exploited_count, "risk": risk,
        }
        if len(self.summaries) >= 256:
            del self.summaries[next(iter(self.summaries))]
        self.summaries[day] = summary
        return summary

    def plan(self, day, slots):
        if self.requirements and slots:
            return DependencyPlanner(self, day, slots).plan()
        return self.plan_independent_upgrades(day, slots)

    def eligible_deployments(self, day):
        weekday = day % 7
        for did in self.deployment_order:
            deployment = self.deployments[did]
            if weekday in deployment.info["windows"] and not any(
                low <= day <= high for low, high in deployment.freezes
            ):
                yield did, deployment

    def package_options(self, package, day):
        if package not in self.upgrade_options:
            options = PackageOptions(self.releases[package], self.yanked[package],
                                     self.package_advisories[package], day)
            self.upgrade_options[package] = options.versions, lru_cache(maxsize=512)(options.upgrades)
        return self.upgrade_options[package]

    def plan_independent_upgrades(self, day, slots):
        if slots == 0:
            return []

        groups = defaultdict(list)
        versions = {}
        for did, deployment in self.eligible_deployments(day):
            for package, version in deployment.packages.items():
                if len(self.releases[package]) < 2:
                    continue
                opened = self.affected(package, version)
                if not opened:
                    continue
                versions[package], upgrades = self.package_options(package, day)
                plain = package[0] == "plain"
                overdue = deployment.overdue(package, opened, day, self.advisories)
                number = version_key(package[0], version)
                for index, reduction, closed in upgrades(number, opened, overdue, plain):
                    group = package, index, did if plain else ""
                    groups[group].append((did, reduction * deployment.info["criticality"], closed))

        assigned = set()
        funded = []
        result = []
        heap = [(slot_candidates(candidates, assigned, group[0])[0], group)
                for group, candidates in groups.items()]
        heapify(heap)
        while heap and len(funded) < slots:
            previous, group = heappop(heap)
            package, index, _ = group
            priority, members = slot_candidates(groups[group], assigned, package)
            if not members:
                continue
            # Another slot may have upgraded some of this group's deployments.
            # Re-rank the group with its remaining benefit before selecting it.
            if priority != previous:
                heappush(heap, (priority, group))
                continue
            funded.append(group)
            for did, _, _ in members:
                assigned.add((did, package))
                result.append({"deployment_id": did, **package_fields(package),
                               "version": versions[package][index]})

        # A paid slot can still close exposures on additional deployments.
        # Prefer the best funded target when several slots can serve one pair.
        remaining = {}
        for group in funded:
            package, index, scope = group
            if scope:
                continue
            for did, reduction, closed in groups[group]:
                pair = did, package
                if pair not in assigned:
                    score = reduction, closed, -index
                    if pair not in remaining or score > remaining[pair]:
                        remaining[pair] = score
        for (did, package), (_, _, negative_index) in sorted(remaining.items()):
            result.append({"deployment_id": did, **package_fields(package),
                           "version": versions[package][-negative_index]})
        return result
