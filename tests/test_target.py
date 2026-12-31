import pytest

import hostscan.command
import hostscan.config
import hostscan.target as target
from hostscan.command import CheckError

OS_RELEASE = """\
PRETTY_NAME="Debian GNU/Linux 13 (trixie)"
VERSION_CODENAME=trixie
ID=debian
"""
STATUS = """\
Package: adduser
Status: install ok installed
Version: 3.152

Package: apt
Status: install ok installed
Version: 3.0.3
"""


def test_log_in(monkeypatch):
    def run(args, timeout):
        commands.append(args)
        return OS_RELEASE + STATUS

    commands = []
    monkeypatch.setattr(hostscan.command, "run", run)
    host = hostscan.config.Host("mail.example.org", 339, "hostscan", "/key")
    system = target.log_in(host, target.Address("ipv4", "192.0.2.1"))
    assert system == target.System("trixie", STATUS)

    # What proves whose machine it is.
    [args] = commands
    assert "StrictHostKeyChecking=yes" in args
    assert "HostKeyAlias=[mail.example.org]:339" in args
    assert "HostName=192.0.2.1" in args
    assert args[args.index("--") + 1] == "mail.example.org"


@pytest.mark.parametrize("output, message", [
    ("", "no list of packages"),
    ("Welcome!\n" * 1000 + OS_RELEASE + STATUS, "no list of packages"),
    (OS_RELEASE.replace("ID=debian", "ID=ubuntu\nID_LIKE=debian") + STATUS, "not a Debian"),
    (OS_RELEASE.replace("trixie", "../x") + STATUS, "not a Debian"),
])
def test_unusable_answer(output, message):
    with pytest.raises(CheckError, match=message):
        target._parse(output)


def test_addresses(monkeypatch):
    def getaddrinfo(name, *_args, **_kwargs):
        return [(target.socket.AF_INET6, 1, 6, "", ("2001:db8::1", 0, 0, 0)),
                (target.socket.AF_INET, 1, 6, "", ("192.0.2.1", 0))]

    monkeypatch.setattr(target.socket, "getaddrinfo", getaddrinfo)
    assert target.addresses("example.org") == [("ipv4", "192.0.2.1"), ("ipv6", "2001:db8::1")]
