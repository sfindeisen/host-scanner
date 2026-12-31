import json

import pytest

import hostscan.command
import hostscan.ssh as ssh
from hostscan.ports import Port
from hostscan.target import Address

V4 = Address("ipv4", "192.0.2.1")
SSH = Port("tcp", 339, "ssh", False, "OpenSSH")


def _entry(algorithm, **notes):
    return {"algorithm": algorithm, "notes": notes}


# As ssh-audit 3.3.0 writes it, in part.
RESULT = {
    "kex": [_entry("sntrup761x25519-sha512", info=["available since OpenSSH 9.9"])],
    "key": [_entry("ssh-ed25519")],
    "enc": [],
    "mac": [_entry("umac-64@openssh.com", warn=["using encrypt-and-MAC mode",
                                                "using small 64-bit tag size"]),
            _entry("hmac-sha1", fail=["using broken SHA-1 hash algorithm"],
                   warn=["using encrypt-and-MAC mode"])],
}


@pytest.mark.parametrize("usage, extra", [
    ("--skip-rate-test   skip the connection rate test", ["--skip-rate-test"]),
    ("--port", [])])
def test_check(monkeypatch, usage, extra):
    def run(args, timeout, is_ok):
        if args == ["ssh-audit", "--help"]:
            return usage
        assert args == (["ssh-audit", "--json", "--no-colors", "--port", "339"] + extra
                        + ["192.0.2.1"])
        assert [code for code in range(-1, 5) if is_ok(code)] == [0, 2, 3]
        return json.dumps(RESULT)

    monkeypatch.setattr(hostscan.command, "run", run)
    assert ssh.check(V4, SSH) == [
        "fail: mac hmac-sha1: using broken SHA-1 hash algorithm",
        "warn: mac umac-64@openssh.com: using encrypt-and-MAC mode; using small 64-bit tag size",
        "warn: mac hmac-sha1: using encrypt-and-MAC mode"]


@pytest.mark.parametrize("output", ["", "[]", "{}", '{"kex": [{}]}'])
def test_unusable_output(monkeypatch, output):
    monkeypatch.setattr(hostscan.command, "run", lambda args, timeout, is_ok: output)
    with pytest.raises(hostscan.command.CheckError, match="cannot read"):
        ssh.check(V4, SSH)
