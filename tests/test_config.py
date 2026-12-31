import pytest

import hostscan.config as config


def _load(tmp_path, text):
    path = tmp_path / "hostscan.conf"
    path.write_text(text)
    return config.load(str(path))


def test_hosts_take_what_they_leave_out_from_default(tmp_path):
    (tmp_path / "key").touch()
    hosts = _load(tmp_path, f"""
[DEFAULT]
ssh_port = 339
ssh_user = hostscan
ssh_key = {tmp_path}/key

[Mail.Example.org]
mail_domains = example.org example.net
dkim_selectors = 2026a

[www.example.org]
ssh_port = 22
""")
    key = str(tmp_path / "key")
    assert hosts == [
        config.Host("mail.example.org", 339, "hostscan", key, ("example.org", "example.net"),
                    ("2026a",)),
        config.Host("www.example.org", 22, "hostscan", key)]


@pytest.mark.parametrize("text, message", [
    ("", "no hosts"),
    ("[www.example.org]\nssh_prot = 22", "unknown setting: ssh_prot"),
    ("[www.example.org]\nssh_port = 0", "not a port number"),
    ("[www.example.org]\nssh_port = 65536", "not a port number"),
    ("[www.example.org]\nssh_user = -oProxyCommand=x", "not a user name"),
    ("[www.example.org]\nssh_key = /nonexistent", "no such file"),
    ("[www.example.org]\n[www.example.org]", "already exists"),
])
def test_mistakes_are_errors(tmp_path, text, message):
    with pytest.raises(ValueError, match=message):
        _load(tmp_path, text)


@pytest.mark.parametrize("name", [
    "192.0.2.1", "2001:db8::1", "localhost", "-x.example.org", "x-.example.org", "a..org",
    "example.org.", "exa mple.org", "example.org\n", "ex\u00e4mple.org", "a" * 64 + ".org",
    "a." * 200 + "org"])
def test_not_a_host_name(name):
    with pytest.raises(ValueError):
        config._host_name(name)


@pytest.mark.parametrize("name", ["example.org", "a.b-c.example.org", "xn--exmple-cua.org",
                                  "a" * 63 + ".org", "1.example.org"])
def test_host_name(name):
    assert config._host_name(name) == name
