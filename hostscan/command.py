from __future__ import annotations

import subprocess

# The Debian package of each program hostscan runs.
PACKAGES = {"debsecan": "debsecan", "nmap": "nmap", "ssh": "openssh-client",
            "ssh-audit": "ssh-audit", "sudo": "sudo", "testssl": "testssl.sh"}


# A check could not be made. The message says why.
class CheckError(Exception):
    pass


# Runs ARGS, without a shell, and returns what it writes to stdout. Raises
# CheckError if the program is missing, takes longer than TIMEOUT seconds, or
# exits with a code for which IS_OK is false.
def run(args, timeout, is_ok=lambda code: code == 0):
    try:
        result = subprocess.run(args, stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=timeout, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        raise CheckError(f"{args[0]} is not installed: apt install {PACKAGES[args[0]]}") from None
    except subprocess.TimeoutExpired:
        raise CheckError(f"{args[0]} did not finish within {timeout} seconds") from None
    if not is_ok(result.returncode):
        reason = (result.stderr.strip() or result.stdout.strip()).splitlines()[-1:]
        raise CheckError(": ".join([f"{args[0]} failed (exit code {result.returncode})"] + reason))
    return result.stdout
