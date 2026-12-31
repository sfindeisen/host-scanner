from __future__ import annotations

import xml.etree.ElementTree
from typing import NamedTuple

import hostscan.command

# Of a host whose firewall drops what it does not want, nmap has to wait for
# every single port.
_TIMEOUT = 2 * 3600


# An open port, and what listens there as far as nmap can tell.
class Port(NamedTuple):
    protocol: str               # "tcp" or "udp"
    number: int
    service: str                # nmap's name for the kind of service: "smtp"
    is_tls: bool                # TLS from the start, as opposed to STARTTLS
    product: str                # "Postfix smtpd", or "" if unknown

    def __str__(self):
        return f"{self.protocol}/{self.number}"


# All open TCP ports at ADDRESS.
def tcp(address):
    return _scan(["nmap", "-p-"], address)


# Those of the 100 most common UDP ports at ADDRESS that answer. nmap has to be
# root for this, so sudo may ask for a password.
def udp(address):
    return _scan(["sudo", "nmap", "-sU", "--top-ports", "100"], address)


def _scan(command, address):
    args = command + ["-Pn", "-n", "-sV", "-T4", "-oX", "-"]
    if address.family == "ipv6":
        args.append("-6")
    return _parse(hostscan.command.run(args + [address.ip], _TIMEOUT))


def _parse(output):
    if "<!ENTITY" in output:                    # nmap never writes one
        raise hostscan.command.CheckError("nmap's output is not what it should be")
    try:
        root = xml.etree.ElementTree.fromstring(output.encode())
    except xml.etree.ElementTree.ParseError as e:
        raise hostscan.command.CheckError(f"cannot read nmap's output: {e}") from e
    if root.find("runstats/finished[@exit='success']") is None:
        raise hostscan.command.CheckError("nmap did not finish")
    return [_port(element) for element in root.iterfind("host/ports/port")
            if element.find("state").get("state") == "open"]


def _port(element):
    service = element.find("service")
    if service is None:
        service = {}
    details = [service.get("product"), service.get("version"),
               f"({service.get('extrainfo')})" if service.get("extrainfo") else None]
    return Port(element.get("protocol"), int(element.get("portid")),
                service.get("name", "unknown"), service.get("tunnel") == "ssl",
                " ".join(detail for detail in details if detail))
