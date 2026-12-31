from __future__ import annotations

import configparser
import os.path
import re
from typing import NamedTuple

# A host name with at least two labels, the last one starting with a letter, so
# that no IP address passes: addresses change hands, names stay ours.
_HOST_NAME = re.compile(
    r"\A(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,10}[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_USER = re.compile(r"\A[a-z_][a-z0-9_-]{0,31}\Z")
_SELECTOR = re.compile(r"\A[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?\Z")

_MAX_NAME = 253


# A machine to scan: one section of the config file.
class Host(NamedTuple):
    name: str
    ssh_port: int = 22
    ssh_user: str | None = None         # None: whatever ssh uses by itself
    ssh_key: str | None = None
    mail_domains: tuple[str, ...] = ()
    dkim_selectors: tuple[str, ...] = ()


# The hosts in the config file PATH. Anything in it that is not understood is an
# error: a typo must not leave a check out silently. Raises ValueError or
# OSError.
def load(path):
    parser = configparser.ConfigParser(interpolation=None)
    try:
        with open(path, encoding="utf-8") as f:
            parser.read_file(f)
        hosts = [_host(name, parser[name]) for name in parser.sections()]
    except (configparser.Error, ValueError) as e:
        raise ValueError(f"{path}: {e}") from e
    if not hosts:
        raise ValueError(f"{path}: no hosts in it")
    return hosts


def _host(name, section):
    settings = {}
    for key, value in section.items():
        if key not in _SETTINGS:
            raise ValueError(f"[{name}] unknown setting: {key}")
        try:
            settings[key] = _SETTINGS[key](value)
        except ValueError as e:
            raise ValueError(f"[{name}] {key}: {e}") from e
    return Host(_host_name(name), **settings)


def _host_name(text):
    return _matching(_HOST_NAME, text.lower(), "a host name (IP addresses are not accepted)")


def _matching(pattern, text, what):
    if len(text) > _MAX_NAME or not pattern.match(text):
        raise ValueError(f"not {what}: {text!r}")
    return text


def _port(text):
    if not (text.isascii() and text.isdigit() and len(text) <= 5 and 1 <= int(text) <= 65535):
        raise ValueError(f"not a port number: {text!r}")
    return int(text)


def _key_file(text):
    path = os.path.expanduser(text)
    if not os.path.isfile(path):
        raise ValueError(f"no such file: {text!r}")
    return path


_SETTINGS = {
    "ssh_port": _port,
    "ssh_user": lambda text: _matching(_USER, text, "a user name"),
    "ssh_key": _key_file,
    "mail_domains": lambda text: tuple(_host_name(word) for word in text.split()),
    "dkim_selectors": lambda text: tuple(
        _matching(_SELECTOR, word.lower(), "a DKIM selector") for word in text.split()),
}
