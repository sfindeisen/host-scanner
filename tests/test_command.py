import sys

import pytest

import hostscan.command as command


def test_run():
    assert command.run([sys.executable, "-c", "print('\\xe9')"], 10) == "\xe9\n"


@pytest.mark.parametrize("code, message", [
    ("import sys; sys.exit('why\\nit failed')", r"exit code 1\): it failed"),
    ("import time; time.sleep(60)", "did not finish within 1 seconds"),
])
def test_failure(code, message):
    with pytest.raises(command.CheckError, match=message):
        command.run([sys.executable, "-c", code], 1)


def test_missing_program(monkeypatch):
    monkeypatch.setitem(command.PACKAGES, "no-such-program", "some-package")
    with pytest.raises(command.CheckError, match="apt install some-package"):
        command.run(["no-such-program"], 10)
