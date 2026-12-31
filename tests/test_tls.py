import json

import pytest

import hostscan.command
import hostscan.tls as tls
from hostscan.command import CheckError
from hostscan.ports import Port
from hostscan.target import Address

SMTP = Port("tcp", 25, "smtp", False, "Postfix smtpd")
HTTPS = Port("tcp", 443, "http", True, "nginx")


# As testssl.sh 3.2.1 writes it.
def _finding(severity, what, finding, **more):
    return dict({"id": what, "ip": "mail.example.org/192.0.2.1", "port": "25",
                 "severity": severity, "finding": finding}, **more)


def _testssl(monkeypatch, findings):
    def run(args, timeout, is_ok):
        commands.append(args)
        with open(args[args.index("--jsonfile") + 1], "w", encoding="utf-8") as f:
            json.dump(findings, f)

    commands = []
    monkeypatch.setattr(hostscan.command, "run", run)
    return commands


def test_check(monkeypatch):
    commands = _testssl(monkeypatch, [
        _finding("WARN", "engine_problem", "No engine or GOST support"),
        _finding("LOW", "TLS1", "offered (deprecated)"),
        _finding("HIGH", "LOGJAM-common_primes", "Oakley Group 2", cve="CVE-2015-4000")])
    assert tls.check("mail.example.org", Address("ipv6", "2001:db8::1"), SMTP) == [
        "LOW: TLS1: offered (deprecated)",
        "HIGH: LOGJAM-common_primes: Oakley Group 2 (CVE-2015-4000)"]
    [args] = commands
    assert args[args.index("--ip") + 1] == "[2001:db8::1]"
    assert args[-3:] == ["--starttls", "smtp", "mail.example.org:25"]


def test_no_starttls(monkeypatch):
    _testssl(monkeypatch, [_finding("FATAL", "scanProblem", "No STARTTLS found in handshake"),
                           _finding("WARN", "scanTime", "Scan interrupted")])
    [text] = tls.check("mail.example.org", Address("ipv4", "192.0.2.1"), SMTP)
    assert "does not offer STARTTLS" in text


@pytest.mark.parametrize("findings, message", [
    ([_finding("FATAL", "scanProblem", "Can't connect")], "gave up: Can't connect"),
    ([_finding("WARN", "scanTime", "Scan interrupted")], "gave up: Scan interrupted"),
    ({"id": "TLS1"}, "cannot read"),
    ([{"id": "TLS1"}], "cannot read"),
])
def test_no_result_is_an_error(monkeypatch, findings, message):
    _testssl(monkeypatch, findings)
    with pytest.raises(CheckError, match=message):
        tls.check("mail.example.org", Address("ipv4", "192.0.2.1"), HTTPS)


def test_testssl_writes_no_file(monkeypatch):
    monkeypatch.setattr(hostscan.command, "run", lambda args, timeout, is_ok: "")
    with pytest.raises(CheckError, match="cannot read"):
        tls.check("mail.example.org", Address("ipv4", "192.0.2.1"), HTTPS)


@pytest.mark.parametrize("port, expected", [
    (SMTP, True), (HTTPS, True), (Port("tcp", 80, "http", False, ""), False),
    (Port("udp", 25, "smtp", False, ""), False)])
def test_is_expected(port, expected):
    assert tls.is_expected(port) == expected
