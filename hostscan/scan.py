from __future__ import annotations

import logging

import hostscan.domains
import hostscan.mail
import hostscan.packages
import hostscan.ports
import hostscan.ssh
import hostscan.target
import hostscan.tls
from hostscan.command import CheckError
from hostscan.report import CRYPTO, ERROR, MAIL, NOTE, PORT, VULN, Line


# Scans one host, gathering the lines of its report. UDP ports are looked at only
# if WITH_UDP.
class Scan:
    def __init__(self, host, with_udp):
        self.host = host
        self.with_udp = with_udp
        self.lines = []

    def add(self, kind, where, text):
        self.lines.append(Line(kind, self.host.name, where, text))

    # Returns what CHECK, which is called WHAT, returns for ARGS. If the check
    # cannot be made, reports that and returns None.
    def attempt(self, where, what, check, *args):
        logging.info("%s: %s: %s", self.host.name, where, what)
        try:
            return check(*args)
        except CheckError as e:
            self.add(ERROR, where, f"{what}: {e}")
            return None

    def run(self):
        systems = self.log_in()
        if not systems:
            self.add(ERROR, "host", "not scanned: could not make sure that this is your machine")
            return self.lines
        self.check_packages(next(iter(systems.values())))
        # Each port, with an address it is open at: what listens there is the same at
        # the others, so it is checked only once.
        ports = {}
        for address in systems:
            for port in self.scan_ports(address):
                ports.setdefault(port, address)
        if not self.with_udp:
            self.add(NOTE, "udp", "not scanned: that takes --udp")
        for port, address in ports.items():
            if hostscan.tls.is_expected(port):
                self.check_tls(address, port)
            if hostscan.mail.is_mail(port):
                self.check_mail(address, port)
        if self.host.mail_domains and 25 not in [port.number for port in ports]:
            self.add(NOTE, "tcp/25", "not checked: closed from here, though this server handles "
                                     "mail; your internet provider may block it")
        for domain in self.host.mail_domains:
            self.check_domain(domain)
        # Last, because it connects many times without a login, for which fail2ban
        # may well ban this machine.
        self.log_in_again(systems)
        for port, address in ports.items():
            if port.protocol == "tcp" and port.service == "ssh":
                self.check_ssh(address, port)
        return self.lines

    # The addresses that have proven to be the host's, each with its System.
    # Only these may be scanned.
    def log_in(self):
        systems = {}
        addresses = self.attempt("host", "name lookup", hostscan.target.addresses, self.host.name)
        for address in addresses or []:
            if not hostscan.target.is_routable(address):
                self.add(NOTE, address.family, f"not scanned: no route from here to {address.ip}")
                continue
            system = self.attempt(address.family, "login", hostscan.target.log_in, self.host,
                                  address)
            if system is not None:
                systems[address] = system
        return systems

    # Makes sure that nothing has blocked this machine while it scanned SYSTEMS.
    def log_in_again(self, systems):
        for address in systems:
            if self.attempt(address.family, "second login", hostscan.target.log_in, self.host,
                            address) is None:
                self.add(ERROR, address.family, "the server or a firewall may have blocked this "
                                                "machine; do not rely on this report")

    def check_packages(self, system):
        result = self.attempt("packages", "known vulnerabilities", hostscan.packages.check, system)
        if result is None:
            return
        (updates, unfixed) = result
        for text in updates:
            self.add(VULN, "packages", text)
        self.add(NOTE, "packages",
                 f"{unfixed} known vulnerabilities have no fix yet in {system.codename}")

    # The open ports at ADDRESS.
    def scan_ports(self, address):
        ports = self.attempt(address.family, "TCP port scan", hostscan.ports.tcp, address)
        if ports is None:
            return []
        if self.host.ssh_port not in [port.number for port in ports]:
            self.add(ERROR, address.family,
                     f"TCP port scan: missed port {self.host.ssh_port}, where sshd listens; "
                     "the server or a firewall may have blocked this machine")
        if self.with_udp:
            ports += self.attempt(address.family, "UDP port scan", hostscan.ports.udp,
                                  address) or []
        for port in ports:
            what = f"TLS, {port.service}" if port.is_tls else port.service
            self.add(PORT, f"{address.family} {port}", f"{what}: {port.product or 'unknown'}")
        return ports

    def check_tls(self, address, port):
        for text in self.attempt(str(port), "TLS", hostscan.tls.check, self.host.name, address,
                                 port) or []:
            self.add(CRYPTO, str(port), text)

    def check_mail(self, address, port):
        (problems, notes) = self.attempt(str(port), "mail service", hostscan.mail.check,
                                         self.host.name, address, port) or ([], [])
        for text in problems:
            self.add(MAIL, str(port), text)
        for text in notes:
            self.add(NOTE, str(port), text)

    def check_domain(self, domain):
        selectors = self.host.dkim_selectors
        for text in self.attempt(domain, "mail domain", hostscan.domains.check, domain,
                                 selectors) or []:
            self.add(MAIL, domain, text)
        if not selectors:
            self.add(NOTE, domain, "DKIM not checked: that takes dkim_selectors in the config file")

    def check_ssh(self, address, port):
        for text in self.attempt(str(port), "SSH algorithms", hostscan.ssh.check, address,
                                 port) or []:
            self.add(CRYPTO, str(port), text)
