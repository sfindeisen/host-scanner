# hostscan

hostscan looks at your own Debian servers from the outside, the way an attacker
would, and reports what listens there and what is wrong with it.

Scan only machines that are yours.

## Configuration

`~/.config/hostscan/hostscan.conf` lists the servers, by name. An IP address is
not accepted: addresses change, and yours may be somebody else's tomorrow.

    [DEFAULT]
    ssh_port = 339
    ssh_user = hostscan
    ssh_key = ~/.ssh/hostscan

    [mail.example.org]
    mail_domains = example.org example.net
    dkim_selectors = 2026a

    [www.example.org]
    ssh_port = 22

What is in `[DEFAULT]` applies to every server that does not say otherwise. All
settings are optional:

- `ssh_port`, `ssh_user`, `ssh_key`: how to log in. The default is port 22, and
  the user and key that `ssh` would use by itself.
- `mail_domains`: the domains in the addresses of the mail this server handles.
- `dkim_selectors`: the names of the DKIM keys it signs with.

Keep this file, and the reports, out of any public repository: they tell an
attacker where to start.

## Development

    python3 -m pytest
