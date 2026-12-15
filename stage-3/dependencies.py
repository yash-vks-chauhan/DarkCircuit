from bisect import bisect_left
from collections import defaultdict, deque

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


def feasible_upgrades(current, newer, requires):
    """Remove versions whose outgoing requirements have no remaining support."""
    domains = {package: [version, *newer(package)] for package, version in current.items()}
    dependents = defaultdict(set)
    queued = set()
    pending = deque()
    for package, domain in domains.items():
        for version in domain[1:]:
            for target in requires(package, version):
                dependents[target].add(package)
                if package not in queued:
                    queued.add(package)
                    pending.append(package)

    def supported(target, bounds):
        versions = domains.get(target, ())
        low, high = bounds
        index = 0 if low is None else bisect_left(versions, low)
        return index < len(versions) and (high is None or versions[index] < high)

    while pending:
        package = pending.popleft()
        queued.remove(package)
        previous = domains[package]
        # An unchanged version may already have broken requirements on other
        # unchanged packages. The search checks it if those packages move.
        remaining = [previous[0]]
        for version in previous[1:]:
            if all(supported(target, bounds) for target, bounds in requires(package, version).items()):
                remaining.append(version)
        if len(remaining) < len(previous):
            domains[package] = remaining
            for dependent in dependents[package] - queued:
                queued.add(dependent)
                pending.append(dependent)
    return {package: tuple(domain[1:]) for package, domain in domains.items()}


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
        self.feasible = None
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
        if self.feasible is None:
            self.feasible = feasible_upgrades(self.current, self.newer, self.requires)
        if target not in self.feasible[package]:
            return None
        return self.repair(chosen, funded, remaining - fee)

    def repair(self, chosen, funded, remaining):
        repairs = None
        # A violated edge has at least one fixed, upgraded endpoint. Any valid
        # extension must repair it by moving the other endpoint to a newer release.
        for source, target, bounds in self.violations(chosen):
            if source in chosen and target in chosen:
                return None
            if source in chosen:
                change = target
                candidates = (version for version in self.feasible.get(target, ()) if in_range(version, bounds))
            else:
                change = source
                candidates = (version for version in self.feasible[source]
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
        for fee, version in sorted(options):
            result = self.repair({**chosen, change: version}, funded, remaining - fee)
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
            for package, version in deployment.packages.items():
                opened = fleet.affected(package, version)
                if not opened or not context.newer(package):
                    continue
                overdue = deployment.overdue(package, opened, day, fleet.advisories)
                versions, choices = fleet.package_options(package, day)
                options = sorted(choices(context.current[package], opened, overdue, False),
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
