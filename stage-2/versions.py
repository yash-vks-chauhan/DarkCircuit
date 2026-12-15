import re
from functools import lru_cache


ECOSYSTEMS = ("plain", "wren", "heron", "crane")
NUMBER = r"(?:0|[1-9][0-9]{0,8})"
CORE = rf"{NUMBER}(?:\.{NUMBER}){{2}}"
IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
PLAIN = re.compile(CORE)
WREN = re.compile(rf"({CORE})(?:-({IDENTIFIERS}))?(?:\+{IDENTIFIERS})?")
HERON = re.compile(rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})(?:(a|b|rc|\.post|\.dev)({NUMBER}))?")
CRANE = re.compile(rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
RUNS = re.compile(r"([^0-9]*)([0-9]*)")
CRANE_CHARACTERS = {"~": 0, ".": 128, "+": 129}
HERON_SUFFIXES = (".dev", "a", "b", "rc", None, ".post")


def package_key(record):
    return record.get("ecosystem", "plain"), record["package"]


def package_fields(package):
    ecosystem, name = package
    return {"ecosystem": ecosystem, "package": name}


def crane_part(part):
    runs = []
    for text, digits in RUNS.findall(part):
        if not text and not digits:
            break
        if len(digits) > 9:
            return None
        # Rank 1 represents the end of the non-digit run, between tilde and letters.
        letters = tuple(CRANE_CHARACTERS.get(char, ord(char)) for char in text)
        runs.append(((*letters, 1), int(digits or 0)))
    return (*runs, ((1,), 0))


@lru_cache(maxsize=16384)
def version_key(ecosystem, version):
    """Return an orderable identity for a version, or None for invalid text."""
    if len(version) > 64:
        return None
    if ecosystem == "plain":
        return tuple(map(int, version.split("."))) if PLAIN.fullmatch(version) else None
    if ecosystem == "wren":
        match = WREN.fullmatch(version)
        if match is None:
            return None
        core, prerelease = match.groups()
        identifiers = []
        for identifier in prerelease.split(".") if prerelease is not None else ():
            if identifier.isdecimal():
                if len(identifier) > 9 or (len(identifier) > 1 and identifier.startswith("0")):
                    return None
                identifiers.append((1, int(identifier)))
            else:
                identifiers.append((0, identifier))
        return tuple(map(int, core.split("."))), prerelease is None, tuple(identifiers)
    if ecosystem == "heron":
        match = HERON.fullmatch(version)
        if match is None:
            return None
        epoch, release, suffix, number = match.groups()
        components = tuple(map(int, release.split(".")))
        padded = components + (0,) * (5 - len(components))
        return int(epoch or 0), padded, HERON_SUFFIXES.index(suffix), int(number or 0)
    match = CRANE.fullmatch(version)
    if match is None:
        return None
    epoch, upstream, revision = match.groups()
    upstream, revision = crane_part(upstream), crane_part(revision or "0")
    if upstream is not None and revision is not None:
        return int(epoch or 0), upstream, revision
    return None
