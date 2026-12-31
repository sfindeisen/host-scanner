from __future__ import annotations

import os.path
import re
import tempfile

import hostscan.command

_TIMEOUT = 600

# A line of debsecan: "CVE-2025-61984 openssh-server (fixed, high urgency)". It
# tells which bug a package has, and whether an update fixes it.
_LINE = re.compile(r"\A((?:CVE|TEMP)-[0-9A-F-]{1,40}) ([a-z0-9][a-z0-9.+-]{0,200})"
                   r"(?: \(([^()]{0,200})\))?\Z")

_SHOWN = 5


# The known vulnerabilities in the packages of SYSTEM (see hostscan.target), by
# the data of Debian's security team. Returns a text for each set of packages
# that an update would fix, and the number of vulnerabilities that no update
# fixes yet.
def check(system):
    with tempfile.TemporaryDirectory(prefix="hostscan-") as tmp:
        path = os.path.join(tmp, "status")
        with open(path, "w", encoding="utf-8") as f:
            f.write(system.packages)
        output = hostscan.command.run(
            ["debsecan", "--suite", system.codename, "--status", path], _TIMEOUT)
    return _parse(output)


def _parse(output):
    fixed = {}                                  # package -> bugs
    unfixed = set()
    for line in output.splitlines():
        match = _LINE.match(line)
        if match is None:
            raise hostscan.command.CheckError(f"cannot read debsecan's output: {line!r}")
        (bug, package, notes) = match.groups()
        if "fixed" in (notes or "").split(", "):
            fixed.setdefault(package, set()).add(bug)
        else:
            unfixed.add(bug)
    # Packages built from the same source share their bugs: one text for all.
    packages = {}                               # bugs -> packages
    for package, bugs in sorted(fixed.items()):
        packages.setdefault(tuple(sorted(bugs, reverse=True)), []).append(package)
    return ([_text(names, bugs) for bugs, names in packages.items()], len(unfixed))


def _text(names, bugs):
    more = [f"{len(bugs) - _SHOWN} more"] if len(bugs) > _SHOWN else []
    return f"update {', '.join(names)}: {', '.join(list(bugs[:_SHOWN]) + more)}"
