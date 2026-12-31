from __future__ import annotations

import re
import socket
from typing import NamedTuple

import hostscan.command

_DEBIAN = re.compile(r"^ID=debian$", re.MULTILINE)
_CODENAME = re.compile(r"^VERSION_CODENAME=([a-z]{1,20})$", re.MULTILINE)

_FAMILIES = {socket.AF_INET: "ipv4", socket.AF_INET6: "ipv6"}

# /etc/os-release is a few lines. /var/lib/dpkg/status, which starts with the
# word below, describes the installed packages.
_COMMAND = ["cat", "/etc/os-release", "/var/lib/dpkg/status"]
_FIRST_PACKAGE = "\nPackage: "
_MAX_OS_RELEASE = 4096


class Address(NamedTuple):
    family: str                 # "ipv4" or "ipv6"
    ip: str


# What a host says about itself to whom it lets in.
class System(NamedTuple):
    codename: str               # of the Debian release, such as "trixie"
    packages: str               # the contents of /var/lib/dpkg/status


# The addresses that the host name NAME has now.
def addresses(name):
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as e:
        raise hostscan.command.CheckError(f"cannot resolve the name: {e}") from e
    return sorted({Address(_FAMILIES[family], sockaddr[0])
                   for family, _type, _proto, _name, sockaddr in found if family in _FAMILIES})


# True if this machine has a route to ADDRESS. (Connecting a UDP socket sends
# nothing.)
def is_routable(address):
    family = socket.AF_INET6 if address.family == "ipv6" else socket.AF_INET
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.connect((address.ip, 9))
    except OSError:
        return False
    return True


# Logs in to HOST at ADDRESS and returns its System. This also proves that the
# address is still HOST's: ssh compares the key of the machine there with the one
# in known_hosts, and gives up if it is another one or not known. So call this
# before anything else is sent to ADDRESS.
def log_in(host, address):
    known_as = host.name if host.ssh_port == 22 else f"[{host.name}]:{host.ssh_port}"
    options = {
        "BatchMode": "yes",
        "ClearAllForwardings": "yes",
        "ConnectTimeout": "20",
        "ControlPath": "none",          # no open connection, to whichever address
        "HostKeyAlias": known_as,       # look it up by name, not by address
        "HostName": address.ip,
        "ProxyCommand": "none",
        "StrictHostKeyChecking": "yes",
    }
    args = ["ssh", "-a", "-T", "-x", "-p", str(host.ssh_port)]
    for name, value in options.items():
        args += ["-o", f"{name}={value}"]
    if host.ssh_user is not None:
        args += ["-l", host.ssh_user]
    if host.ssh_key is not None:
        args += ["-i", host.ssh_key, "-o", "IdentitiesOnly=yes"]
    return _parse(hostscan.command.run(args + ["--", host.name] + _COMMAND, timeout=120))


def _parse(output):
    end = output.find(_FIRST_PACKAGE, 0, _MAX_OS_RELEASE)
    if end == -1:
        raise hostscan.command.CheckError("logged in, but got no list of packages")
    (os_release, packages) = (output[:end], output[end + 1:])
    codename = _CODENAME.search(os_release)
    if not _DEBIAN.search(os_release) or codename is None:
        raise hostscan.command.CheckError("this is not a Debian system")
    return System(codename[1], packages)
