from __future__ import annotations

import argparse
import logging
import os
import os.path
import sys

import hostscan.config
import hostscan.scan
from hostscan.report import ERROR, PROBLEMS


def _build_parser():
    parser = argparse.ArgumentParser(
        prog="hostscan", allow_abbrev=False,
        description="Looks at your own Debian servers from the outside, and reports what "
                    "listens there and what is wrong with it.",
        epilog="Scan only machines that are yours.")
    parser.add_argument("host", nargs="*",
                        help="scan only these hosts of the config file (default: all)")
    parser.add_argument("--config", metavar="FILE", default=_default_config(),
                        help="the config file (default: %(default)s)")
    parser.add_argument("--udp", action="store_true",
                        help="also look at the 100 most common UDP ports (needs sudo)")
    return parser


def _default_config():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, "hostscan", "hostscan.conf")


# The hosts to scan: those of NAMES that are in the config file PATH, or all of
# them. Raises ValueError or OSError.
def _hosts(path, names):
    hosts = {host.name: host for host in hostscan.config.load(path)}
    for name in names:
        if name.lower() not in hosts:
            raise ValueError(f"{path}: no host {name!r} in it")
    return [hosts[name.lower()] for name in names] or list(hosts.values())


# Runs hostscan with the arguments ARGV (default: sys.argv[1:]). Returns the
# exit code.
def main(argv=None):
    args = _build_parser().parse_args(argv)
    logging.basicConfig(stream=sys.stderr, format="hostscan: %(message)s", level=logging.INFO)
    try:
        hosts = _hosts(args.config, args.host)
    except (OSError, ValueError) as e:
        logging.error("%s", e)
        return 2
    lines = []
    for host in hosts:
        report = hostscan.scan.Scan(host, args.udp).run()
        for line in report:
            print(line, flush=True)
        lines += report
    return _exit_code(lines)


# 2 if some check could not be made, 1 if there is a problem, else 0.
def _exit_code(lines):
    kinds = {line.kind for line in lines}
    if ERROR in kinds:
        return 2
    return 1 if kinds & PROBLEMS else 0
