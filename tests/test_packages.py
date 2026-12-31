import os.path

import pytest

import hostscan.command
import hostscan.packages as packages
from hostscan.target import System


def test_check(monkeypatch):
    def run(args, timeout):
        with open(args[args.index("--status") + 1], encoding="utf-8") as f:
            seen.append((args[args.index("--suite") + 1], f.read(), f.name))
        return ("CVE-2025-61984 openssh-client (fixed)\n"
                "CVE-2025-61984 openssh-server (fixed)\n"
                "CVE-2026-3497 openssh-client (fixed, remotely exploitable, high urgency)\n"
                "CVE-2026-3497 openssh-server (fixed, remotely exploitable, high urgency)\n"
                "CVE-2026-43964 postfix (fixed, low urgency)\n"
                "CVE-2026-106552 openssh-client\n"
                "CVE-2026-106552 openssh-server (remotely exploitable)\n"
                "TEMP-0841856-B18BAF bash\n")

    seen = []
    monkeypatch.setattr(hostscan.command, "run", run)
    assert packages.check(System("trixie", "Package: a\n")) == ([
        "update openssh-client, openssh-server: CVE-2026-3497, CVE-2025-61984",
        "update postfix: CVE-2026-43964"], 2)
    [(suite, status, path)] = seen
    assert (suite, status) == ("trixie", "Package: a\n")
    assert not os.path.exists(path)


def test_many_vulnerabilities():
    output = "".join(f"CVE-2026-{n} linux-image-amd64 (fixed)\n" for n in range(1001, 1009))
    assert packages._parse(output) == (["update linux-image-amd64: CVE-2026-1008, CVE-2026-1007, "
                                        "CVE-2026-1006, CVE-2026-1005, CVE-2026-1004, 3 more"], 0)


def test_no_vulnerabilities():
    assert packages._parse("") == ([], 0)


@pytest.mark.parametrize("line", ["CVE-2026-1", "cve-2026-1 bash", "CVE-2026-1 Bash",
                                  "CVE-2026-1 bash fixed", "CVE-2026-1 bash (fixed) x"])
def test_unusable_output(line):
    with pytest.raises(hostscan.command.CheckError, match="cannot read"):
        packages._parse(line)
