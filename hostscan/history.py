from __future__ import annotations

import os
import os.path

from hostscan.report import ERROR, NOTE


# What in LINES, the report on HOST_NAME, is new since the last report saved in
# DIRECTORY, and what is gone. Then saves this one there. Notes do not count.
#
# If a check could not be made, its lines may be missing for that reason alone:
# then nothing counts as gone, the errors are listed, and nothing is saved.
def changes(directory, host_name, lines):
    path = os.path.join(directory, f"{host_name}.txt")
    errors = [str(line) for line in lines if line.kind == ERROR]
    now = [str(line) for line in lines if line.kind not in (ERROR, NOTE)]
    before = _read(path)
    result = errors + [f"NEW   {line}" for line in now if line not in before]
    if not errors:
        result += [f"GONE  {line}" for line in before if line not in now]
        _write(path, now)
    return result


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().splitlines()
    except FileNotFoundError:
        return []


# Only its owner may read the file: it tells an attacker where to start.
def _write(path, lines):
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    new = path + ".new"
    with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w",
              encoding="utf-8") as f:
        f.writelines(f"{line}\n" for line in lines)
    os.replace(new, path)
