import pytest

import hostscan.command
import hostscan.ports as ports
from hostscan.target import Address

# As nmap 7.95 writes it.
XML = """\
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" version="7.95">
<host><status state="up" reason="user-set" reason_ttl="0"/>
<address addr="192.0.2.1" addrtype="ipv4"/>
<ports><extraports state="closed" count="65531"></extraports>
<port protocol="tcp" portid="25"><state state="open" reason="syn-ack" reason_ttl="64"/>\
<service name="smtp" product="Postfix smtpd" hostname=" mail" method="probed" conf="10"/></port>
<port protocol="tcp" portid="339"><state state="open" reason="syn-ack" reason_ttl="64"/>\
<service name="ssh" product="OpenSSH" version="10.0p2 Debian 7+deb13u4" extrainfo="protocol 2.0" \
method="probed" conf="10"/></port>
<port protocol="tcp" portid="445"><state state="filtered" reason="no-response"/></port>
<port protocol="tcp" portid="465"><state state="open" reason="syn-ack" reason_ttl="64"/>\
<service name="smtp" product="Postfix smtpd" tunnel="ssl" method="probed" conf="10"/></port>
<port protocol="tcp" portid="4711"><state state="open" reason="syn-ack" reason_ttl="64"/></port>
</ports></host>
<runstats><finished time="1798729680" exit="success"/></runstats>
</nmaprun>
"""


def test_tcp(monkeypatch):
    def run(args, timeout):
        commands.append(args)
        return XML

    commands = []
    monkeypatch.setattr(hostscan.command, "run", run)
    assert ports.tcp(Address("ipv6", "2001:db8::1")) == [
        ("tcp", 25, "smtp", False, "Postfix smtpd"),
        ("tcp", 339, "ssh", False, "OpenSSH 10.0p2 Debian 7+deb13u4 (protocol 2.0)"),
        ("tcp", 465, "smtp", True, "Postfix smtpd"),
        ("tcp", 4711, "unknown", False, "")]
    assert "-6" in commands[0] and commands[0][-1] == "2001:db8::1"


@pytest.mark.parametrize("output, message", [
    ("", "cannot read"),
    (XML.replace('exit="success"', 'exit="error"'), "did not finish"),
    (XML.replace("<!DOCTYPE nmaprun>", '<!DOCTYPE nmaprun [<!ENTITY a "a">]>'), "not what it"),
])
def test_unusable_output(output, message):
    with pytest.raises(hostscan.command.CheckError, match=message):
        ports._parse(output)
