import contextlib
import socket
import threading

import pytest

import hostscan.mail as mail
from hostscan.command import CheckError
from hostscan.ports import Port
from hostscan.target import Address

LOCALHOST = Address("ipv4", "127.0.0.1")
SILENT_SMTP = {"EHLO": "250 mail", "MAIL": "250 ok", "QUIT": "221 bye"}


# Runs a mail server on localhost that says GREETING, and then answers each line
# by its first word in ANSWERS. Yields its port number and the lines it gets.
@contextlib.contextmanager
def _server(greeting, answers):
    def serve():
        with contextlib.suppress(OSError):
            (connection, _address) = listener.accept()
            with connection, connection.makefile("rw", newline="") as f:
                f.write(greeting + "\r\n")
                f.flush()
                for line in f:
                    lines.append(line.strip())
                    words = [word for word in line.upper().split() if word in answers]
                    f.write(answers[words[0]].replace("TAG", line.split()[0]) + "\r\n")
                    f.flush()

    lines = []
    with socket.create_server(("127.0.0.1", 0)) as listener:
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        yield listener.getsockname()[1], lines
        thread.join(5)


def _check(service, greeting, answers):
    with _server(greeting, answers) as (number, lines):
        result = mail.check("mail.example.org", LOCALHOST, Port("tcp", number, service, False, ""))
    return result, lines


def test_open_relay():
    answers = dict(SILENT_SMTP, EHLO="250-mail\r\n250 AUTH PLAIN", RCPT="250 ok")
    ((problems, notes), lines) = _check("smtp", "220 mail ESMTP", answers)
    assert ["AUTH before STARTTLS" in problems[0], "open relay" in problems[1]] == [True, True]
    assert notes == []
    assert "DATA" not in lines


@pytest.mark.parametrize("answer", ["554 5.7.1 <hostscan@example.com>: Relay access denied",
                                    "454 4.7.1 <hostscan@example.com>: Relay access denied"])
def test_no_relay(answer):
    (result, _lines) = _check("smtp", "220 mail ESMTP", dict(SILENT_SMTP, RCPT=answer))
    assert result == ([], [f"does not relay mail: {answer}"])


def test_greylisting_proves_nothing():
    with pytest.raises(CheckError, match="cannot tell"):
        _check("smtp", "220 mail ESMTP", dict(SILENT_SMTP, RCPT="450 4.2.0 Greylisted"))


@pytest.mark.parametrize("capabilities, count", [
    ("IMAP4rev1 STARTTLS LOGINDISABLED", 0), ("IMAP4rev1 STARTTLS AUTH=PLAIN", 1)])
def test_imap(capabilities, count):
    answers = {"CAPABILITY": f"* CAPABILITY {capabilities}\r\nTAG OK done",
               "LOGOUT": "* BYE\r\nTAG OK done"}
    (result, _lines) = _check("imap", "* OK ready", answers)
    assert len(result[0]) == count


@pytest.mark.parametrize("capabilities, count", [("STLS", 0), ("STLS\r\nUSER", 1),
                                                 ("STLS\r\nSASL PLAIN", 1), ("SASL", 0)])
def test_pop3(capabilities, count):
    (result, _lines) = _check("pop3", "+OK ready", {"CAPA": f"+OK\r\n{capabilities}\r\n."})
    assert len(result[0]) == count


def test_no_mail_server():
    with pytest.raises(CheckError):
        _check("smtp", "SSH-2.0-OpenSSH_10.0", SILENT_SMTP)
