# hostscan

hostscan looks at your own Debian servers from the outside, the way an attacker
would, and reports what listens there and what is wrong with it.

Scan only machines that are yours. hostscan makes sure of that: before it scans
an address, it logs in there over SSH, and `ssh` compares the server's host key
with the one in your `known_hosts`. If the name points to another machine, say
because the DNS record is out of date, that machine gets no more than this one
connection.

## Usage

    python3 -m hostscan                       # all servers in the config file
    python3 -m hostscan mail.example.org      # only this one
    python3 -m hostscan --udp                 # UDP ports, too; asks for sudo's password
    python3 -m hostscan --changes             # only what has changed, see below

It prints one line for each thing it has to say: what kind it is, the server,
what on the server it is about, and the text.

- `PORT`: an open port, and what listens there.
- `VULN`: packages with known vulnerabilities that an update fixes.
- `CRYPTO`: weak or obsolete cryptography, with the severity that `testssl.sh`
  or `ssh-audit` gives it.
- `MAIL`: a mail server or mail domain that others can abuse: an open relay,
  passwords taken without TLS, or missing or weak SPF, DMARC and DKIM records.
- `NOTE`: good to know.
- `ERROR`: a check that could not be made. The report is incomplete.

The exit code is 2 if there is an `ERROR`, else 1 if there is a problem (any kind
but `PORT` and `NOTE`), else 0.

It looks at all TCP ports. If the server's firewall drops what it does not want,
as it should, that takes a while. The TLS checks take about a minute for each
port that offers TLS.

### Every day

With `--changes`, hostscan compares its report with the one it saved the last time
with `--changes`, and prints only what is `NEW` and what is `GONE`, and any
`ERROR`. If there is nothing to say, it prints nothing, so cron sends you a mail
only if something has changed:

    30 4 * * *  cd ~/host-scanner && python3 -m hostscan --changes

The reports are in `~/.local/state/hostscan`, for your eyes only.

## Installation

On the machine you scan from:

    sudo apt install debsecan nmap openssh-client python3-dnspython socat \
        ssh-audit testssl.sh

Do not scan a server from its own network: what its router or firewall keeps out
would look open.

`debsecan` downloads the data of Debian's security team to this machine, and
compares it here with the server's list of packages. It says nothing about
software that did not come from Debian, such as what `pip` installed, and has no
data any more for releases that Debian no longer supports, such as Debian 11:
that is an `ERROR`.
An updated package may still need its service restarted.

To find out whether a mail server is an open relay, hostscan asks it to take mail
for `hostscan@example.com`, but never sends the mail itself. Some internet
providers block connections to port 25. Then this cannot be checked from there,
and a `NOTE` says so, if the config file gives the server `mail_domains`.

### On each server

hostscan logs in to read two files: `/etc/os-release` and `/var/lib/dpkg/status`,
which lists the installed packages. Any account on the server may read them, and
nobody without one can. Give hostscan an account and a key of its own that can do
nothing else:

    # on your machine
    ssh-keygen -t ed25519 -f ~/.ssh/hostscan

    # on the server, as root
    adduser --disabled-password --gecos "" hostscan
    install -d -m 700 -o hostscan -g hostscan ~hostscan/.ssh
    editor ~hostscan/.ssh/authorized_keys

with this one line, which ends in the contents of `~/.ssh/hostscan.pub`:

    restrict,command="cat /etc/os-release /var/lib/dpkg/status" ssh-ed25519 AAAA...

Then log in once by hand, and compare the fingerprint that `ssh` shows with the
server's own (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`):

    ssh -p 339 -i ~/.ssh/hostscan hostscan@mail.example.org

If the server runs fail2ban, exempt your address. `ssh-audit` connects many times
without a login, and that can get you banned, also from logging in yourself. For
example, in `/etc/fail2ban/jail.d/60-hostscan.local`:

    [DEFAULT]
    ignoreip = 127.0.0.1/8 ::1 203.0.113.7

hostscan notices most bans: it logs in again when it is done with all but
`ssh-audit`, which comes last, and reports an `ERROR` if that fails.

If a cron job is to run hostscan, the key must not have a passphrase. That is
what the restrictions are for.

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
