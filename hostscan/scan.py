from __future__ import annotations

import logging

import hostscan.target
from hostscan.command import CheckError
from hostscan.report import ERROR, NOTE, Line


# Scans one host, gathering the lines of its report.
class Scan:
    def __init__(self, host):
        self.host = host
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
