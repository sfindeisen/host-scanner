import base64

import pytest

import hostscan.domains as domains

DMARC = "v=DMARC1; p=reject"
KEY_2048 = base64.b64encode(b"x" * 294).decode()
KEY_1024 = base64.b64encode(b"x" * 162).decode()


@pytest.fixture
def dns(monkeypatch):
    records = {"example.org": ["v=spf1 mx -all"], "_dmarc.example.org": [DMARC],
               "2026a._domainkey.example.org": [f"v=DKIM1; k=rsa; p={KEY_2048}"]}
    monkeypatch.setattr(domains, "_txt", lambda name, must_exist=False: records.get(name, []))
    return records


def test_all_is_well(dns):
    assert domains.check("example.org", ("2026a",)) == []


@pytest.mark.parametrize("records, message", [
    ([], "no SPF record"),
    (["google-site-verification=x", "v=spf10 -all"], "no SPF record"),
    (["v=spf1 mx -all", "v=spf1 a -all"], "more than one"),
    (["v=spf1 mx +all"], "allows every server"),
    (["v=spf1 mx ALL"], "allows every server"),
    (["v=spf1 mx ?all"], "does not forbid"),
    (["v=spf1 mx"], "does not forbid"),
    (["v=spf1 mx ~all"], None),
    (["V=SPF1 redirect=_spf.example.net"], None)])
def test_spf(records, message):
    problems = domains._check_spf(records)
    assert len(problems) == (0 if message is None else 1)
    assert message is None or message in problems[0]


@pytest.mark.parametrize("domain, records, message", [
    ("example.org", {}, "no DMARC record"),
    ("example.org", {"_dmarc.example.org": ["v=DMARC1; p=none"]}, "policy is 'none'"),
    ("example.org", {"_dmarc.example.org": ["v=DMARC1;p=quarantine; rua=mailto:a@b.c"]}, None),
    ("lists.example.org", {"_dmarc.example.org": [DMARC]}, None),
    ("lists.example.org", {"_dmarc.example.org": [DMARC + "; sp=none"]}, "policy is 'none'"),
    ("lists.example.org", {"_dmarc.org": [DMARC]}, "no DMARC record")])
def test_dmarc(monkeypatch, domain, records, message):
    monkeypatch.setattr(domains, "_txt", lambda name: records.get(name, []))
    problems = domains._check_dmarc(domain)
    assert len(problems) == (0 if message is None else 1)
    assert message is None or message in problems[0]


@pytest.mark.parametrize("record, message", [
    ("v=DKIM1; p=", "is revoked"),
    ("v=DKIM1; p=!", "cannot be read"),
    (f"v=DKIM1; p={KEY_1024}", "shorter than 2048"),
    (f"v=DKIM1; k=ed25519; p={base64.b64encode(b'x' * 32).decode()}", None),
    ("something else", "there is none")])
def test_dkim(dns, record, message):
    dns["2026a._domainkey.example.org"] = [record]
    problems = domains.check("example.org", ("2026a",))
    assert len(problems) == (0 if message is None else 1)
    assert message is None or message in problems[0]
