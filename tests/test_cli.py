import pytest

import hostscan.cli as cli


@pytest.fixture
def config(tmp_path):
    path = tmp_path / "hostscan.conf"
    path.write_text("[a.example.org]\n[b.example.org]\n")
    return str(path)


def test_hosts(config):
    assert [host.name for host in cli._hosts(config, [])] == ["a.example.org", "b.example.org"]
    assert [host.name for host in cli._hosts(config, ["B.example.org"])] == ["b.example.org"]


def test_scans_no_host_that_is_not_in_the_config_file(config, caplog):
    assert cli.main(["--config", config, "c.example.org"]) == 2
    assert "no host 'c.example.org'" in caplog.text


def test_no_config_file(tmp_path):
    assert cli.main(["--config", str(tmp_path / "none")]) == 2
