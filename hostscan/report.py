from __future__ import annotations

from typing import NamedTuple

# The kinds of lines in a report.
CRYPTO = "CRYPTO"           # weak or obsolete cryptography
ERROR = "ERROR"             # a check that could not be made
MAIL = "MAIL"               # a mail server or mail domain that others can abuse
NOTE = "NOTE"               # good to know
PORT = "PORT"               # an open port, and what listens there
VULN = "VULN"               # a known vulnerability that an update fixes

# Those that call for action.
PROBLEMS = {CRYPTO, MAIL, VULN}

_MAX_TEXT = 500


# One line of a report: WHERE is the part of the host it is about, such as
# "tcp/25".
class Line(NamedTuple):
    kind: str
    host: str
    where: str
    text: str

    # Much of TEXT comes from the scanned host, which may be under somebody
    # else's control. So no control character gets to the terminal.
    def __str__(self):
        text = "".join(c if c.isprintable() else "?" for c in self.text[:_MAX_TEXT])
        return f"{self.kind:<7}{self.host}  {self.where:<13}  {text}"
