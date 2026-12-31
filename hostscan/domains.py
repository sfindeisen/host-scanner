from __future__ import annotations

import base64
import binascii

from hostscan.command import CheckError

_TIMEOUT = 15

# An RSA key of 2048 bits takes this many bytes at least, in either of the two
# encodings in use.
_RSA_2048 = 270


# What is wrong with the DNS records that keep others from sending mail in the
# name of DOMAIN: a list of texts. SELECTORS are the names of its DKIM keys.
def check(domain, selectors):
    problems = _check_spf(_txt(domain, must_exist=True)) + _check_dmarc(domain)
    for selector in selectors:
        problems += [f"DKIM key {selector}: {problem}"
                     for problem in _check_dkim(_txt(f"{selector}._domainkey.{domain}"))]
    return problems


# The TXT records of NAME. If it MUST_EXIST but does not, raises CheckError:
# either the name is wrong, or the DNS server.
def _txt(name, must_exist=False):
    try:
        import dns.exception
        import dns.resolver
    except ImportError:
        raise CheckError("python3-dnspython is not installed: "
                         "apt install python3-dnspython") from None
    try:
        answer = dns.resolver.resolve(name, "TXT", lifetime=_TIMEOUT)
    except dns.resolver.NoAnswer:
        return []
    except dns.resolver.NXDOMAIN:
        if must_exist:
            raise CheckError(f"there is no domain {name}") from None
        return []
    except dns.exception.DNSException as e:
        raise CheckError(f"cannot look up {name}: {e}") from e
    return [b"".join(record.strings).decode("utf-8", "replace") for record in answer]


def _check_spf(records):
    policies = [record.lower().split() for record in records
                if record.lower().split()[:1] == ["v=spf1"]]
    if not policies:
        return ["no SPF record: it does not say which servers may send its mail"]
    if len(policies) > 1:
        return ["more than one SPF record: that is an error, so none of them counts"]
    [terms] = policies
    if any(term in ("all", "+all") for term in terms):
        return ["SPF allows every server to send its mail (+all)"]
    if "-all" in terms or "~all" in terms or any(term.startswith("redirect=") for term in terms):
        return []
    return ["SPF does not forbid other servers to send its mail (neither -all nor ~all)"]


# A domain without a DMARC record has the policy of the closest one above it.
def _check_dmarc(domain):
    labels = domain.split(".")
    for i in range(len(labels) - 1):
        for record in _txt("_dmarc." + ".".join(labels[i:])):
            tags = _tags(record)
            if tags.get("v") == "DMARC1":
                policy = tags.get("p", "none") if i == 0 else tags.get("sp", tags.get("p", "none"))
                if policy.lower() in ("quarantine", "reject"):
                    return []
                return [f"DMARC policy is {policy!r}: receivers are not asked to refuse forged "
                        "mail"]
    return ["no DMARC record: receivers are not asked to refuse forged mail"]


def _check_dkim(records):
    keys = [tags for tags in map(_tags, records) if "p" in tags]
    if not keys:
        return ["there is none in the DNS"]
    problems = []
    for tags in keys:
        try:
            key = base64.b64decode("".join(tags["p"].split()), validate=True)
        except binascii.Error:
            problems.append("cannot be read")
            continue
        if not key:
            problems.append("is revoked")
        elif tags.get("k", "rsa") == "rsa" and len(key) < _RSA_2048:
            problems.append("is shorter than 2048 bits")
    return problems


# The tags of a DMARC or DKIM record: "v=DMARC1; p=none".
def _tags(record):
    pairs = [part.partition("=") for part in record.split(";")]
    return {name.strip(): value.strip() for name, _equals, value in pairs}
