import stat

from hostscan.history import changes
from hostscan.report import ERROR, NOTE, PORT, Line

NAME = "mail.example.org"
SSH = Line(PORT, NAME, "ipv4 tcp/22", "ssh")
SMTP = Line(PORT, NAME, "ipv4 tcp/25", "smtp")
HTTP = Line(PORT, NAME, "ipv4 tcp/80", "http")
FAILED = Line(ERROR, NAME, "packages", "debsecan failed")


def test_changes(tmp_path):
    state = str(tmp_path / "hostscan")
    assert changes(state, NAME, [SSH, SMTP]) == [f"NEW   {SSH}", f"NEW   {SMTP}"]
    assert changes(state, NAME, [SSH, SMTP, Line(NOTE, NAME, "udp", "not scanned")]) == []
    assert changes(state, NAME, [SSH, HTTP]) == [f"NEW   {HTTP}", f"GONE  {SMTP}"]


def test_an_incomplete_report_replaces_none(tmp_path):
    changes(str(tmp_path), NAME, [SSH, SMTP])
    for _ in range(2):
        assert changes(str(tmp_path), NAME, [SSH, HTTP, FAILED]) == [
            str(FAILED), f"NEW   {HTTP}"]
    assert changes(str(tmp_path), NAME, [SSH, SMTP]) == []


def test_only_the_owner_may_read_the_reports(tmp_path):
    changes(str(tmp_path / "hostscan"), NAME, [SSH])
    modes = [stat.S_IMODE(path.stat().st_mode)
             for path in (tmp_path / "hostscan", tmp_path / "hostscan" / f"{NAME}.txt")]
    assert modes == [0o700, 0o600]
