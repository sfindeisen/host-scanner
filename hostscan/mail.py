from __future__ import annotations

import imaplib
import poplib
import smtplib

from hostscan.command import CheckError

_TIMEOUT = 30

# Reserved for examples (RFC 2606), so mail to it is never the host's own.
_FOREIGN_RECIPIENT = "hostscan@example.com"

# What the three libraries raise. (That of smtplib is an OSError.)
_FAILURES = (OSError, EOFError, imaplib.IMAP4.error, poplib.error_proto)


# True if check() knows the service at PORT.
def is_mail(port):
    return port.protocol == "tcp" and port.service in _CHECKS


# Looks at the mail service at PORT of ADDRESS, which belongs to the host NAME.
# Returns a list of texts that say what is wrong, and one of texts that are good
# to know.
#
# No password is ever sent, so certificates are not verified here: hostscan.tls
# reports a bad one, and that must not keep the rest from being checked.
def check(name, address, port):
    try:
        return _CHECKS[port.service](name, address, port)
    except _FAILURES as e:
        raise CheckError(f"{type(e).__name__}: {e}") from e


def _check_smtp(name, address, port):
    problems = []
    client = smtplib.SMTP_SSL if port.is_tls else smtplib.SMTP
    with client(address.ip, port.number, timeout=_TIMEOUT) as smtp:
        smtp.ehlo_or_helo_if_needed()
        if not port.is_tls:
            if smtp.has_extn("auth"):
                problems.append("takes passwords without TLS: it offers AUTH before STARTTLS")
            if smtp.has_extn("starttls"):
                smtp.starttls()
                smtp.ehlo()
        (is_accepted, answer) = _ask_to_relay(smtp, f"postmaster@{name}")
    if is_accepted:
        problems.append(f"open relay: it takes mail to {_FOREIGN_RECIPIENT} from anybody")
        return (problems, [])
    return (problems, [f"does not relay mail: {answer}"])


# Asks to pass on mail from SENDER that is none of the server's business, but
# never sends the mail itself. Returns whether the server would take it, and its
# answer.
def _ask_to_relay(smtp, sender):
    (code, answer) = smtp.mail(sender)
    if code == 250:
        (code, answer) = smtp.rcpt(_FOREIGN_RECIPIENT)
    text = f"{code} {answer.decode('utf-8', 'replace')}"
    # "Try again later" may have nothing to do with relaying. Postfix, however, by
    # default also denies relaying with a temporary error: "454 4.7.1 Relay access
    # denied".
    if 400 <= code < 500 and "relay" not in text.lower():
        raise CheckError(f"cannot tell whether it is an open relay: {text}")
    return (code in (250, 251), text)


def _check_imap(_name, address, port):
    if port.is_tls:
        return ([], [])
    with imaplib.IMAP4(address.ip, port.number, timeout=_TIMEOUT) as imap:
        if "LOGINDISABLED" in imap.capabilities:
            return ([], [])
    return (["takes passwords without TLS: no LOGINDISABLED before STARTTLS"], [])


def _check_pop3(_name, address, port):
    if port.is_tls:
        return ([], [])
    pop3 = poplib.POP3(address.ip, port.number, timeout=_TIMEOUT)
    try:
        capabilities = pop3.capa()
    finally:
        pop3.close()
    if "USER" in capabilities or capabilities.get("SASL"):
        return (["takes passwords without TLS: it offers USER or SASL before STLS"], [])
    return ([], [])


_CHECKS = {"imap": _check_imap, "pop3": _check_pop3, "smtp": _check_smtp,
           "submission": _check_smtp}
