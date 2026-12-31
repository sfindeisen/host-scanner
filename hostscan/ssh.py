from __future__ import annotations

import json

import hostscan.command

_TIMEOUT = 600

# ssh-audit 3.2 and later also tries how fast it can connect, which is close to
# an attack. This leaves that out; older versions do not know it.
_NO_FLOOD = "--skip-rate-test"

# Exit codes of ssh-audit with a result: all is well, warnings, failures.
_RESULTS = {0, 2, 3}

_LEVELS = ("fail", "warn")


# What is wrong with the algorithms that sshd offers at PORT of ADDRESS: a list
# of texts.
def check(address, port):
    args = ["ssh-audit", "--json", "--no-colors", "--port", str(port.number)]
    if _NO_FLOOD in hostscan.command.run(["ssh-audit", "--help"], _TIMEOUT, lambda code: True):
        args.append(_NO_FLOOD)
    output = hostscan.command.run(args + [address.ip], _TIMEOUT, lambda code: code in _RESULTS)
    try:
        return _parse(json.loads(output))
    except (ValueError, KeyError, TypeError, AttributeError) as e:
        raise hostscan.command.CheckError(f"cannot read ssh-audit's output: {e}") from e


def _parse(result):
    return [f"{level}: {kind} {entry['algorithm']}: {'; '.join(entry['notes'][level])}"
            for level in _LEVELS
            for kind in ("kex", "key", "enc", "mac")
            for entry in result[kind] if entry["notes"].get(level)]
