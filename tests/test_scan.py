import pytest

import hostscan.config
import hostscan.scan
import hostscan.target
from hostscan.command import CheckError
from hostscan.target import Address, System

V4 = Address("ipv4", "192.0.2.1")
V6 = Address("ipv6", "2001:db8::1")


# A scan of a host that lets us in.
@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setattr(hostscan.target, "addresses", lambda name: [V4, V6])
    monkeypatch.setattr(hostscan.target, "is_routable", lambda address: True)
    monkeypatch.setattr(hostscan.target, "log_in", lambda host, address: System("trixie", ""))
    return hostscan.scan.Scan(hostscan.config.Host("mail.example.org"))


def _lines(scan):
    return [(line.kind, line.where, line.text) for line in scan.run()]


def test_only_addresses_that_prove_to_be_the_hosts_count(scan, monkeypatch):
    def log_in(host, address):
        if address == V4:
            raise CheckError("Host key verification failed.")
        return System("trixie", "")

    monkeypatch.setattr(hostscan.target, "log_in", log_in)
    assert scan.log_in() == {V6: System("trixie", "")}
    assert scan.lines[0].text == "login: Host key verification failed."


def test_a_host_that_does_not_let_us_in_is_not_scanned(scan, monkeypatch):
    def log_in(host, address):
        raise CheckError("Host key verification failed.")

    monkeypatch.setattr(hostscan.target, "log_in", log_in)
    assert [line[:2] for line in _lines(scan)] == [
        ("ERROR", "ipv4"), ("ERROR", "ipv6"), ("ERROR", "host")]


def test_no_route(scan, monkeypatch):
    monkeypatch.setattr(hostscan.target, "is_routable", lambda address: address == V4)
    assert list(scan.log_in()) == [V4]
    assert [line.kind for line in scan.lines] == ["NOTE"]
