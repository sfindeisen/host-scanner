import pytest

import hostscan.config
import hostscan.domains
import hostscan.mail
import hostscan.packages
import hostscan.ports
import hostscan.scan
import hostscan.ssh
import hostscan.target
import hostscan.tls
from hostscan.command import CheckError
from hostscan.ports import Port
from hostscan.target import Address, System

V4 = Address("ipv4", "192.0.2.1")
V6 = Address("ipv6", "2001:db8::1")
SSH = Port("tcp", 22, "ssh", False, "OpenSSH 10.0p2 Debian 7+deb13u4")


# A scan of a host that lets us in.
@pytest.fixture
def scan(monkeypatch):
    monkeypatch.setattr(hostscan.target, "addresses", lambda name: [V4, V6])
    monkeypatch.setattr(hostscan.target, "is_routable", lambda address: True)
    monkeypatch.setattr(hostscan.target, "log_in", lambda host, address: System("trixie", ""))
    monkeypatch.setattr(hostscan.packages, "check", lambda system: ([], 3))
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: [SSH])
    monkeypatch.setattr(hostscan.ports, "udp", lambda address: pytest.fail("needs --udp"))
    monkeypatch.setattr(hostscan.tls, "check", lambda name, address, port: [])
    monkeypatch.setattr(hostscan.ssh, "check", lambda address, port: [])
    return hostscan.scan.Scan(hostscan.config.Host("mail.example.org"), with_udp=False)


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


def test_ports(scan, monkeypatch):
    https = Port("tcp", 443, "http", True, "nginx")
    monkeypatch.setattr(hostscan.target, "addresses", lambda name: [V4])
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: [SSH, https])
    assert _lines(scan) == [
        ("NOTE", "packages", "3 known vulnerabilities have no fix yet in trixie"),
        ("PORT", "ipv4 tcp/22", "ssh: OpenSSH 10.0p2 Debian 7+deb13u4"),
        ("PORT", "ipv4 tcp/443", "TLS, http: nginx"),
        ("NOTE", "udp", "not scanned: that takes --udp")]


def test_tls_is_checked_once_per_port(scan, monkeypatch):
    smtp = Port("tcp", 25, "smtp", False, "Postfix smtpd")
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: [SSH, smtp])
    monkeypatch.setattr(hostscan.tls, "check", lambda name, address, port: [f"at {address.ip}"])
    assert [line for line in _lines(scan) if line[0] == "CRYPTO"] == [
        ("CRYPTO", "tcp/25", "at 192.0.2.1")]


# Such as that of a machine that fail2ban has banned, to which all is closed.
@pytest.mark.parametrize("found", [[], [Port("tcp", 80, "http", False, "nginx")]])
def test_a_port_scan_that_misses_sshd_is_incomplete(scan, monkeypatch, found):
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: list(found))
    scan.scan_ports(V4)
    assert [line.kind for line in scan.lines] == ["ERROR"] + ["PORT"] * len(found)
    assert "missed port 22" in scan.lines[0].text


def test_packages(scan, monkeypatch):
    monkeypatch.setattr(hostscan.packages, "check", lambda system: (["update a: CVE-2026-1"], 0))
    scan.check_packages(System("trixie", ""))
    assert [line.kind for line in scan.lines] == ["VULN", "NOTE"]


def test_ssh_is_checked_last(scan, monkeypatch):
    smtp = Port("tcp", 25, "smtp", False, "Postfix smtpd")
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: [SSH, smtp])
    monkeypatch.setattr(hostscan.tls, "check", lambda name, address, port: ["LOW: TLS1"])
    monkeypatch.setattr(hostscan.ssh, "check", lambda address, port: ["fail: mac hmac-sha1"])
    assert [line[1:] for line in _lines(scan) if line[0] == "CRYPTO"] == [
        ("tcp/25", "LOW: TLS1"), ("tcp/22", "fail: mac hmac-sha1")]


def test_a_ban_during_the_scan_is_noticed(scan, monkeypatch):
    def log_in(host, address):
        logins.append(address)
        if len(logins) > 1:
            raise CheckError("Connection refused")
        return System("trixie", "")

    logins = []
    monkeypatch.setattr(hostscan.target, "addresses", lambda name: [V4])
    monkeypatch.setattr(hostscan.target, "log_in", log_in)
    texts = [line.text for line in scan.run() if line.kind == "ERROR"]
    assert texts[0] == "second login: Connection refused"
    assert "do not rely on this report" in texts[1]


def test_mail(scan, monkeypatch):
    smtp = Port("tcp", 25, "smtp", False, "Postfix smtpd")
    monkeypatch.setattr(hostscan.ports, "tcp", lambda address: [SSH, smtp])
    monkeypatch.setattr(hostscan.mail, "check", lambda name, address, port: (["open"], ["hello"]))
    monkeypatch.setattr(hostscan.domains, "check", lambda domain, selectors: ["no SPF record"])
    scan.host = scan.host._replace(mail_domains=("example.org",))
    lines = _lines(scan)
    assert [line for line in lines if line[0] == "MAIL"] == [
        ("MAIL", "tcp/25", "open"), ("MAIL", "example.org", "no SPF record")]
    assert ("NOTE", "tcp/25", "hello") in lines
    assert any(line[:2] == ("NOTE", "example.org") and "DKIM not checked" in line[2]
               for line in lines)


def test_port_25_is_blocked(scan, monkeypatch):
    monkeypatch.setattr(hostscan.domains, "check", lambda domain, selectors: [])
    scan.host = scan.host._replace(mail_domains=("example.org",))
    assert [text for kind, where, text in _lines(scan) if where == "tcp/25"] == [
        "not checked: closed from here, though this server handles mail; your internet "
        "provider may block it"]
