from bisect import bisect_left, bisect_right
from collections import defaultdict, deque
from itertools import accumulate

from versions import package_fields, version_key


def in_range(version, bounds):
    low, high = bounds
    return version is not None and (low is None or low <= version) and (high is None or version < high)


def provenance(packages, requirements):
    installed = dict(packages)
    graph = {}
    children = set()
    for package, version in packages:
        number = version_key(package[0], version)
        graph[package] = [target for target in requirements.get((package, number), ())
                          if target in installed]
        children.update(graph[package])
    roots = {package: [] for package in graph}
    for root in sorted(graph.keys() - children):
        pending = [root]
        seen = {root}
        while pending:
            package = pending.pop()
            roots[package].append(root[1])
            for target in graph[package]:
                if target not in seen:
                    seen.add(target)
                    pending.append(target)
    return roots


class UpgradeConstraints:
    def __init__(self, current, newer, requires):
        self.current = current
        self.domains = {}
        self.ranges = defaultdict(dict)
        self.incident = defaultdict(list)
        boundaries = defaultdict(set)
        for package, installed in current.items():
            candidates = []
            for version in (installed, *newer(package)):
                requirements = requires(package, version)
                # A newer release cannot require a missing package. An unchanged
                # release can retain its existing unmet requirements.
                if version != installed and requirements.keys() - current.keys():
                    continue
                candidates.append(version)
                for target, bounds in requirements.items():
                    if target in current:
                        self.ranges[package, target][version] = bounds
                        boundaries[target].update(bound for bound in bounds if bound is not None)
            self.domains[package] = tuple(candidates)
        for edge in self.ranges:
            source, target = edge
            self.incident[source].append(edge)
            self.incident[target].append(edge)
        self.boundaries = {target: sorted(bounds) for target, bounds in boundaries.items()}

    def interval(self, package, version):
        return bisect_right(self.boundaries.get(package, ()), version)

    def revise(self, source, target, domains):
        """Keep versions with a compatible choice on the other end of this edge."""
        sources, targets = domains[source], domains[target]
        ranges = self.ranges[source, target]
        source_current, target_current = self.current[source], self.current[target]
        target_stays = targets[0] == target_current
        source_choices = []
        # Mark supported intervals of the sorted target domain by their
        # boundaries, without comparing every pair of release versions.
        coverage = [0] * (len(targets) + 1)
        all_targets = False
        for version in sources:
            if version not in ranges:
                source_choices.append(version)
                all_targets = True
                continue
            low, high = ranges[version]
            start = 0 if low is None else bisect_left(targets, low)
            stop = len(targets) if high is None else bisect_left(targets, high)
            both_stay = target_stays and version == source_current
            if start < stop or both_stay:
                source_choices.append(version)
                coverage[start] += 1
                coverage[stop] -= 1
                if both_stay:
                    coverage[0] += 1
                    coverage[1] -= 1
        if all_targets:
            return tuple(source_choices), targets
        target_choices = tuple(version for version, count in zip(targets, accumulate(coverage)) if count)
        return tuple(source_choices), target_choices

    def propagate(self, domains, changed=None):
        edges = self.ranges if changed is None else self.incident.get(changed, ())
        pending = deque(edges)
        queued = set(edges)
        while pending:
            edge = pending.popleft()
            queued.remove(edge)
            revisions = self.revise(*edge, domains)
            for package, versions in zip(edge, revisions):
                if not versions:
                    return False
                if len(versions) != len(domains[package]):
                    domains[package] = versions
                    for neighbor in self.incident[package]:
                        if neighbor != edge and neighbor not in queued:
                            queued.add(neighbor)
                            pending.append(neighbor)
        return True


class DeploymentUpgrades:
    def __init__(self, fleet, did, deployment):
        self.fleet = fleet
        self.did = did
        self.current = {package: version_key(package[0], version)
                        for package, version in deployment.packages.items()}
        self.incoming = defaultdict(list)
        for package, version in self.current.items():
            for target, bounds in self.requires(package, version).items():
                self.incoming[target].append((package, bounds))
        self.available = {}
        self.constraints = None
        self.selected = {}

    def requires(self, package, version):
        return self.fleet.requirements.get((package, version), {})

    def newer(self, package):
        if package not in self.available:
            current = self.current.get(package)
            releases = self.fleet.releases.get(package, ())
            yanked = self.fleet.yanked.get(package, ())
            self.available[package] = () if current is None else tuple(
                version for version in sorted(releases) if version > current and version not in yanked
            )
        return self.available[package]

    def slot(self, package, version):
        return package, version, self.did if package[0] == "plain" else ""

    def violations(self, chosen):
        for package, version in chosen.items():
            for target, bounds in self.requires(package, version).items():
                if not in_range(chosen.get(target, self.current.get(target)), bounds):
                    yield package, target, bounds
            for source, bounds in self.incoming.get(package, ()):
                if source not in chosen and not in_range(version, bounds):
                    yield source, package, bounds

    def search(self, package, target, funded, remaining, support):
        fee = self.slot(package, target) not in funded
        if fee > remaining:
            return None
        chosen = {**self.selected, package: target}
        if not support:
            return chosen if next(self.violations(chosen), None) is None else None
        if self.constraints is None:
            self.constraints = UpgradeConstraints(self.current, self.newer, self.requires)
        domains = self.constraints.domains.copy()
        if target not in domains[package]:
            return None
        domains.update({name: (version,) for name, version in chosen.items()})
        if not self.constraints.propagate(domains):
            return None
        return self.repair(chosen, domains, funded, remaining - fee)

    def repair(self, chosen, domains, funded, remaining):
        required_slots = sum(
            package not in chosen and versions[0] != self.current[package]
            and all(self.slot(package, version) not in funded for version in versions)
            for package, versions in domains.items()
        )
        if required_slots > remaining:
            return None
        repairs = None
        # A violated edge has at least one fixed, upgraded endpoint. Any valid
        # extension must repair it by moving the other endpoint to a newer release.
        for source, target, bounds in self.violations(chosen):
            if source in chosen and target in chosen:
                return None
            if source in chosen:
                change = target
                candidates = (version for version in domains.get(target, ()) if in_range(version, bounds))
            else:
                change = source
                candidates = (version for version in domains[source]
                              if self.permits(source, version, target, chosen[target]))
            options = []
            for version in candidates:
                fee = self.slot(change, version) not in funded
                if fee <= remaining:
                    options.append((fee, version))
            if not options:
                return None
            if repairs is None or len(options) < len(repairs[1]):
                repairs = change, options
        if repairs is None:
            return chosen
        change, options = repairs
        tried = set()
        for fee, version in sorted(options):
            # Versions in the same interval satisfy the same incoming ranges.
            # With identical outgoing requirements and slot cost, they give
            # the rest of this deployment the same choices.
            signature = (fee, self.constraints.interval(change, version),
                         frozenset(self.requires(change, version).items()))
            if signature in tried:
                continue
            tried.add(signature)
            narrowed = {**domains, change: (version,)}
            if not self.constraints.propagate(narrowed, changed=change):
                continue
            result = self.repair({**chosen, change: version}, narrowed, funded, remaining - fee)
            if result is not None:
                return result
        return None

    def permits(self, source, version, target, target_version):
        bounds = self.requires(source, version).get(target)
        return bounds is None or in_range(target_version, bounds)


class DependencyPlanner:
    def __init__(self, fleet, day, slots):
        self.fleet = fleet
        self.slots = slots
        self.funded = set()
        self.upgrades = []
        self.roots = []
        for did, deployment in fleet.eligible_deployments(day):
            if not deployment.opened:
                continue
            context = DeploymentUpgrades(fleet, did, deployment)
            accepted = deployment.accepted_advisories(day)
            for package, version in deployment.packages.items():
                opened, overdue, ignored = fleet.planning_exposures(deployment, package, version, day, accepted)
                if not opened or not context.newer(package):
                    continue
                versions, choices = fleet.package_options(package, day)
                options = sorted(choices(context.current[package], opened, overdue, False, frozenset(ignored)),
                                 key=lambda option: (-option[1], -option[2], option[0]))
                if options:
                    criticality = deployment.info["criticality"]
                    score = options[0][1] * criticality
                    targets = [version_key(package[0], versions[index]) for index, _, _ in options]
                    self.roots.append((-score, did, package, targets, context))
        self.roots.sort(key=lambda root: root[:3])

    def add(self, context, chosen):
        for package in sorted(chosen.keys() - context.selected.keys()):
            version = chosen[package]
            self.funded.add(context.slot(package, version))
            self.upgrades.append({"deployment_id": context.did, **package_fields(package),
                                  "version": self.fleet.releases[package][version]})
        context.selected = chosen

    def attempt(self, root, support):
        _, _, package, targets, context = root
        if package in context.selected:
            return False
        remaining = self.slots - len(self.funded)
        for version in targets:
            chosen = context.search(package, version, self.funded, remaining, support)
            if chosen is not None:
                self.add(context, chosen)
                return True
        return False

    def plan(self):
        while True:
            added = False
            for root in self.roots:
                if self.attempt(root, support=False):
                    added = True
            if not added and not any(self.attempt(root, support=True) for root in self.roots):
                return self.upgrades
