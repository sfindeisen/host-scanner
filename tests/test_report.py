from hostscan.report import NOTE, Line


def test_no_control_characters_reach_the_terminal():
    line = Line(NOTE, "mail.example.org", "tcp/25",
                "220 \x1b[2J\x9b1m\r\n\u202eEvil \u00e9" + "x" * 999)
    text = str(line)
    assert text.startswith("NOTE   mail.example.org  tcp/25")
    assert "220 ?[2J?1m???Evil \u00e9x" in text
    assert text.isprintable() and len(text) < 600
