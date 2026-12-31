from __future__ import annotations

import json
import os.path
import tempfile

import hostscan.command
from hostscan.command import CheckError

_TIMEOUT = 1800

# The services that may switch to TLS later on, by nmap's names for them, and
# testssl.sh's names for how they do that.
_STARTTLS = {"ftp": "ftp", "imap": "imap", "pop3": "pop3", "sieve": "sieve", "smtp": "smtp",
             "submission": "smtp"}

_NO_STARTTLS = "No STARTTLS found in handshake"
_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

# Protocols, ciphers, forward secrecy, the certificate, and known attacks.
_CHECKS = ["--protocols", "--std", "--fs", "--server-defaults", "--vulnerable"]


# True if TLS can be had at PORT, or should.
def is_expected(port):
    return port.protocol == "tcp" and (port.is_tls or port.service in _STARTTLS)


# What is wrong with TLS at PORT of ADDRESS, which belongs to the host NAME: a
# list of texts.
def check(name, address, port):
    ip = f"[{address.ip}]" if address.family == "ipv6" else address.ip
    with tempfile.TemporaryDirectory(prefix="hostscan-") as tmp:
        path = os.path.join(tmp, "testssl.json")
        args = ["testssl", "--quiet", "--color", "0", "--warnings", "batch", "--nodns", "none",
                "--connect-timeout", "20", "--openssl-timeout", "20",
                "--severity", "LOW", "--jsonfile", path, "--ip", ip] + _CHECKS
        if address.family == "ipv6":
            args.append("-6")
        if not port.is_tls:
            args += ["--starttls", _STARTTLS[port.service]]
        # Its exit code counts the problems. Whether it got to the end is in the file.
        hostscan.command.run(args + [f"{name}:{port.number}"], _TIMEOUT, lambda code: True)
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                return _parse(json.load(f))
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise CheckError(f"cannot read testssl's output: {e}") from e


def _parse(findings):
    texts = []
    for finding in findings:
        (severity, what, text) = (finding["severity"], finding["id"], finding["finding"])
        if severity == "FATAL" and text == _NO_STARTTLS:
            return ["HIGH: no TLS at all: the server does not offer STARTTLS"]
        if severity == "FATAL" or what == "scanTime":       # listed only if interrupted
            raise CheckError(f"testssl gave up: {text}")
        if severity in _SEVERITIES:
            cve = f" ({finding['cve']})" if "cve" in finding else ""
            texts.append(f"{severity}: {what}: {text.strip()}{cve}")
    return texts
