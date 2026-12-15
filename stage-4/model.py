from bisect import bisect_left, bisect_right, insort_right
from collections import defaultdict
from dataclasses import dataclass, field
from functools import lru_cache
from heapq import heapify, heappop, heappush
from itertools import accumulate
from operator import itemgetter

from dependencies import DependencyPlanner, provenance
from validation import APIError, range_bounds
from versions import package_fields, package_key, version_key


MUTATION_ROLES = {
    "releases": ("feed",), "yanks": ("feed",), "advisories": ("feed",),
    "exploited": ("feed",), "scans": ("scanner",), "changes": ("ops",),
    "tokens": ("ops",), "plans": ("ops",), "freezes": ("team", "ops"),
    "amendments": ("feed",), "withdrawal": ("feed",), "acceptances": ("team", "ops"),
}
ADVISORY_MUTATIONS = {"exploited", "amendments", "withdrawal"}
TARGETED_MUTATIONS = ADVISORY_MUTATIONS | {"scans", "changes"}
moment = itemgetter(0, 1)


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
    scans: list = field(default_factory=list)
    correction_days: list = field(default_factory=list)
    corrections: list = field(default_factory=list)
    acceptances: dict = field(default_factory=dict)
    history_base: tuple | None = None

    def state(self):
        return DeploymentState(self.info, self.packages, self.opened, self.last_scan_day)

    def record(self, day):
        # These mappings are replaced on writes, so snapshots can share them.
        state = self.state()
        if self.history_days and self.history_days[-1] == day:
            self.history[-1] = state
        else:
            self.history_days.append(day)
            self.history.append(state)

    def at_day(self, day, known=None):
        if known is not None:
            index = bisect_right(self.correction_days, known)
            for first_day, days, states in self.corrections[index:]:
                if first_day <= day:
                    return states[bisect_right(days, day) - 1]
        return self.history[bisect_right(self.history_days, day) - 1]

    def accept(self, advisory_id, start, until):
        periods = self.acceptances.setdefault(advisory_id, [])
        if periods and periods[-1][1] >= until:
            return
        if periods and periods[-1][0] == start:
            periods[-1] = (start, until)
        else:
            periods.append((start, until))

    def accepted_until(self, advisory_id, day):
        periods = self.acceptances.get(advisory_id, ())
        index = bisect_right(periods, day, key=itemgetter(0)) - 1
        if index >= 0 and periods[index][1] >= day:
            return periods[index][1]
        return None

    def accepted_advisories(self, day):
        return frozenset(aid for aid in self.acceptances if self.accepted_until(aid, day) is not None)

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
    def __init__(self, record, flagged_on):
        self.package = package_key(record)
        self.record = {"amended_day": None, "withdrawn_day": None, **record, **package_fields(self.package)}
        self.severity = record["severity"]
        self.exploited_day = record["exploited_day"]
        self.flagged_on = flagged_on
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
        self.bounds = []
        if self.record["withdrawn_day"] is not None:
            return
        bounds = (range_bounds(ecosystem, item) for item in record["ranges"])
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

    def exploited_as_of(self, day, known):
        return self.flagged_on is not None and self.flagged_on <= known and self.exploited_day <= day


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

    def upgrades(self, version, opened, overdue, plain, accepted=frozenset()):
        current = self.positions[version]
        if current == len(self.versions) - 1:
            return ()

        # Scan the newer versions once, using boundaries to update the aggregate
        # coverage count and the extra weight of exposures that stay overdue.
        count_delta = [0] * (len(self.versions) + 1)
        overdue_delta = [0] * len(count_delta)
        accepted_delta = [0] * len(count_delta)
        for aid in accepted:
            for low, high in self.intervals[aid]:
                accepted_delta[low] += self.weights[aid]
                accepted_delta[high] -= self.weights[aid]
        current_risk = 0
        for aid in opened:
            extra = 4 * self.weights[aid] if aid in overdue else 0
            current_risk += self.weights[aid] + extra
            for low, high in self.intervals[aid]:
                count_delta[low] += 1
                count_delta[high] -= 1
                overdue_delta[low] += extra
                overdue_delta[high] -= extra

        choices = []
        best = None
        covered_count = retained_overdue_weight = accepted_weight = 0
        for index in range(len(self.versions)):
            covered_count += count_delta[index]
            retained_overdue_weight += overdue_delta[index]
            accepted_weight += accepted_delta[index]
            closed = len(opened) - covered_count
            if index > current and closed and self.available[index]:
                reduction = current_risk - self.risk_by_version[index] + accepted_weight - retained_overdue_weight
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
        self.sequence = 0
        self.upgrade_floor = 0
        self.tokens = {}
        self.used_tokens = set()
        self.deployments = {}
        self.releases = defaultdict(dict)
        self.requirements = {}
        self.provenance = lru_cache(maxsize=1024)(lambda packages: provenance(packages, self.requirements))
        self.yanked = defaultdict(set)
        self.advisories = {}
        self.advisory_history = defaultdict(list)
        self.coverage_events = defaultdict(list)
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
            deployment.history_base = ((self.day, self.sequence + 1), deployment.state())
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
        if operation in ADVISORY_MUTATIONS:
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

    def revise_scan(self, deployment, day):
        """Replay the corrected deployment from the day of the late scan."""
        start = bisect_left(deployment.history_days, day)
        if start:
            initial = deployment.history[start - 1]
            begin = (day, 0)
        else:
            boundary, initial = deployment.history_base
            begin = max((day, 0), boundary)
        # The old suffix remains visible to reads whose knowledge day precedes
        # the arrival of this scan, even if another scan later rewrites it again.
        deployment.correction_days.append(self.day)
        previous = max(0, start - 1)
        deployment.corrections.append((day, deployment.history_days[previous:], deployment.history[previous:]))
        first_scan = bisect_left(deployment.scans, begin, key=moment)
        events = deployment.scans[first_scan:]
        names = set(initial.packages)
        for _, _, packages in events:
            names.update(packages)
        coverage = {}
        for package in names:
            revisions = self.coverage_events.get(package, ())
            events.extend(revisions[bisect_left(revisions, begin, key=moment):])
            active = coverage[package] = {}
            for aid in self.package_advisories.get(package, ()):
                revisions = self.advisory_history[aid]
                index = bisect_left(revisions, begin, key=moment) - 1
                if index >= 0:
                    active[aid] = revisions[index][2]

        events.sort(key=moment)
        packages, opened, scanned = initial.packages, initial.opened, initial.last_scan_day
        events_index = 0
        days = sorted(set(deployment.history_days[start:]) | {event[0] for event in events})
        states = []
        for effective_day in days:
            revised = opened.copy()
            while events_index < len(events) and events[events_index][0] == effective_day:
                event = events[events_index][2]
                if isinstance(event, Advisory):
                    aid, package = event.record["advisory_id"], event.package
                    coverage[package][aid] = event
                    version = packages.get(package)
                    if version is not None and event.affects(version_key(package[0], version)):
                        revised.setdefault(aid, effective_day)
                    else:
                        revised.pop(aid, None)
                else:
                    for package in packages.keys() | event.keys():
                        old, new = packages.get(package), event.get(package)
                        if old == new:
                            continue
                        number = version_key(package[0], new) if new is not None else None
                        for aid, advisory in coverage[package].items():
                            if number is not None and advisory.affects(number):
                                revised.setdefault(aid, effective_day)
                            else:
                                revised.pop(aid, None)
                    packages, scanned = event, effective_day
                events_index += 1
            if revised != opened:
                opened = revised
            info = deployment.at_day(effective_day).info
            states.append(DeploymentState(info, packages, opened, scanned))
        deployment.history_days[start:] = days
        deployment.history[start:] = states
        deployment.packages, deployment.opened, deployment.last_scan_day = packages, opened, scanned
        deployment.overdue_cache.clear()

    def decide(self, operation, target, body, caller, stage=4):
        day = body["day"]
        earliest = self.day
        if stage >= 4 and operation == "scans":
            earliest = max(self.upgrade_floor, self.day - 14)
        if day < earliest:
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
            record = {**record, **package_fields(package_key(body)), "published_day": day, "exploited_day": None}
            if stage >= 4:
                record.update(amended_day=None, withdrawn_day=None)
            return 201, {"advisory": record}
        if operation in ADVISORY_MUTATIONS:
            return self.revised_advisory(operation, target, body, stage)
        if operation == "scans":
            packages = []
            for item in sorted(body["packages"], key=package_key):
                package = package_key(item)
                if version_key(package[0], item["version"]) not in self.releases.get(package, ()):
                    raise conflict("unknown_release", "The scan names an unreleased package version.")
                packages.append({**item, **package_fields(package)})
            last_scan_day = target.last_scan_day
            view = target.view() if last_scan_day is not None and last_scan_day > day else target.view(
                packages=packages, scan_day=day)
            return 200, {"deployment": view}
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
        if operation == "acceptances":
            deployment = self.deployment(body["deployment_id"], caller)
            if body["advisory_id"] not in deployment.opened:
                raise conflict("not_exposed", "The deployment has no open exposure to that advisory.")
            acceptance = {key: value for key, value in body.items() if key != "day"}
            return 201, {"acceptance": {**acceptance, "from": day}}
        raise AssertionError(operation)

    def revised_advisory(self, operation, advisory, body, stage):
        record = advisory.record.copy()
        day = body["day"]
        if record["withdrawn_day"] is not None:
            raise conflict("withdrawn", "That advisory has been withdrawn.")
        if operation == "amendments":
            record.update({key: value for key, value in body.items() if key != "day"})
            record["amended_day"] = day
        elif operation == "withdrawal":
            record["withdrawn_day"] = day
        else:
            if advisory.exploited_day is not None:
                raise conflict("already_exploited", "That advisory has been flagged.")
            since = body.get("since", day)
            if since < record["published_day"]:
                raise conflict("before_publication", "The exploit predates the advisory's publication.")
            record["exploited_day"] = since
        if stage < 4:
            del record["amended_day"], record["withdrawn_day"]
        return 200, {"advisory": record}

    def apply(self, operation, identifier, body, result):
        day = body["day"]
        self.sequence += 1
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
        elif operation == "advisories" or operation in ADVISORY_MUTATIONS:
            record = result["advisory"]
            prior = self.advisories.get(record["advisory_id"])
            flagged_on = day if operation == "exploited" else prior.flagged_on if prior is not None else None
            advisory = Advisory(record, flagged_on)
            aid, package = record["advisory_id"], advisory.package
            self.advisories[aid] = self.package_advisories[package][aid] = advisory
            self.upgrade_options.pop(package, None)
            if operation == "exploited":
                self.summaries.clear()
            else:
                event = (day, self.sequence, advisory)
                self.advisory_history[aid].append(event)
                self.coverage_events[package].append(event)
                self.affected_cache.pop(package, None)
                for deployment in self.deployments.values():
                    version = deployment.packages.get(package)
                    holds = version is not None and advisory.affects(version_key(package[0], version))
                    was_open = aid in deployment.opened
                    if holds and not was_open:
                        deployment.opened = {**deployment.opened, aid: day}
                    elif was_open and not holds:
                        deployment.opened = deployment.opened.copy()
                        del deployment.opened[aid]
                    if holds or was_open:
                        deployment.overdue_cache.pop(package, None)
                    if holds != was_open:
                        self.record(deployment, day)
        elif operation == "scans":
            packages = {package_key(item): item["version"] for item in body["packages"]}
            deployment = self.deployments[identifier]
            scan = (day, self.sequence, packages)
            if day < self.day:
                insort_right(deployment.scans, scan, key=moment)
                self.revise_scan(deployment, day)
                self.summaries.clear()
            else:
                deployment.scans.append(scan)
                self.apply_scan(deployment, packages, day)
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
        elif operation == "acceptances":
            self.deployments[body["deployment_id"]].accept(body["advisory_id"], day, body["until"])
        self.day = max(self.day, day)
        self.summaries.pop((day, day), None)

    def advisory_at(self, advisory_id, day):
        revisions = self.advisory_history[advisory_id]
        index = bisect_right(revisions, day, key=itemgetter(0)) - 1
        return revisions[index][2] if index >= 0 else None

    def exposures(self, caller, deployment_id, limit, after, ecosystem, day, known):
        items = []
        identifiers = (deployment_id,) if deployment_id is not None else self.deployment_order
        for did in identifiers:
            if did < after[0]:
                continue
            live = self.deployments[did]
            deployment = live if day == self.day else live.at_day(day, known)
            if caller[0] == "team" and deployment.info["team_id"] != caller[1]:
                continue
            via = None
            for aid in sorted(deployment.opened):
                if (did, aid) <= after:
                    continue
                current_advisory = self.advisories[aid]
                advisory = current_advisory if day == self.day else self.advisory_at(aid, day)
                package = advisory.package
                if ecosystem is not None and package[0] != ecosystem:
                    continue
                if len(items) == limit:
                    return {"exposures": items, "has_more": True}
                opened_day = deployment.opened[aid]
                fix_by = opened_day + advisory.fix_interval
                accepted_until = live.accepted_until(aid, day)
                if via is None:
                    via = self.provenance(tuple(sorted(deployment.packages.items())))
                items.append({
                    "deployment_id": did, "advisory_id": aid, **package_fields(package),
                    "version": deployment.packages[package],
                    "opened_day": opened_day, "fix_by": fix_by,
                    "exploited": current_advisory.exploited_as_of(day, known),
                    "overdue": accepted_until is None and day > fix_by, "via": via[package],
                    "accepted_until": accepted_until,
                })
        return {"exposures": items, "has_more": False}

    def summary(self, day, known):
        key = (day, known)
        if key in self.summaries:
            return self.summaries[key]
        open_count = overdue_count = exploited_count = risk = 0
        # Reuse advisory attributes across deployments in this snapshot.
        attributes = {}
        for aid, current_advisory in self.advisories.items():
            advisory = current_advisory if day == self.day else self.advisory_at(aid, day)
            if advisory is not None:
                exploited = current_advisory.exploited_as_of(day, known)
                attributes[aid] = (day - advisory.fix_interval, exploited, advisory.severity * (10 if exploited else 1))
        for live in self.deployments.values():
            deployment = live if day == self.day else live.at_day(day, known)
            accepted = live.accepted_advisories(day)
            open_count += len(deployment.opened)
            subtotal = 0
            for aid, opened in deployment.opened.items():
                cutoff, exploited, weight = attributes[aid]
                exploited_count += exploited
                if aid in accepted:
                    continue
                overdue = opened < cutoff
                overdue_count += overdue
                subtotal += weight * (5 if overdue else 1)
            risk += subtotal * deployment.info["criticality"]
        summary = {
            "day": day, "open_exposures": open_count, "overdue": overdue_count,
            "exploited_open": exploited_count, "risk": risk,
        }
        if len(self.summaries) >= 256:
            del self.summaries[next(iter(self.summaries))]
        self.summaries[key] = summary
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

    def planning_exposures(self, deployment, package, version, day, accepted):
        opened = self.affected(package, version)
        overdue = deployment.overdue(package, opened, day, self.advisories) if opened else frozenset()
        return opened - accepted, overdue, accepted & self.package_advisories[package].keys()

    def plan_independent_upgrades(self, day, slots):
        if slots == 0:
            return []

        groups = defaultdict(list)
        versions = {}
        for did, deployment in self.eligible_deployments(day):
            accepted = deployment.accepted_advisories(day)
            for package, version in deployment.packages.items():
                if len(self.releases[package]) < 2:
                    continue
                opened, overdue, ignored = self.planning_exposures(deployment, package, version, day, accepted)
                if not opened:
                    continue
                versions[package], upgrades = self.package_options(package, day)
                plain = package[0] == "plain"
                number = version_key(package[0], version)
                for index, reduction, closed in upgrades(number, opened, overdue, plain, frozenset(ignored)):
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
