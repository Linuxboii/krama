# krama

A read-only Linux hardening auditor. It walks through a fixed list of checks, marks each one PASS, WARN or FAIL, and tells you how to fix whatever failed. Point it at `/` or at a mounted disk image.

## The name

*Krama* (क्रम) is Sanskrit for a step, sequence or proper order. Hardening is done step by step, in order, and this tool walks those steps.

## Checks

| check | what is examined | outcome |
|---|---|---|
| `ssh` | `/etc/ssh/sshd_config` plus `Include` files, first-match-wins like sshd | `PermitRootLogin`, `PasswordAuthentication`, `Protocol 1`, `PermitEmptyPasswords`, `X11Forwarding`, `MaxAuthTries`; warns that `Match` blocks were not evaluated |
| `world-writable` | every file and directory under the scan dirs | FAIL for world-writable files, and for world-writable dirs without the sticky bit |
| `suid` | SUID/SGID regular files under the scan dirs | WARN for any not on a list of common legitimate ones (`passwd`, `sudo`, `ping`, ...) |
| `passwd` | `/etc/passwd` | FAIL for UID 0 accounts other than root, and for an empty password field |
| `shadow` | `/etc/shadow` (if readable) | FAIL for accounts with an empty hash; SKIP when not run as root |
| `firewall` | ufw, firewalld, nftables, iptables-persistent configs and systemd `wants` links | PASS if one is enabled at boot, WARN if only installed, FAIL if none |
| `updates` | `unattended-upgrades` (APT) or `dnf-automatic` | PASS if automatic updates are on |
| `sysctl` | 15 network/kernel keys from `/etc/sysctl.conf` and `sysctl.d` (systemd-sysctl precedence); live `/proc/sys` values win when present | redirects, source routing, `rp_filter`, `tcp_syncookies`, `log_martians`, `accept_ra`, ASLR, ... |

Everything is read from the filesystem, never from running commands, so `--root /mnt/image` audits an offline image exactly the same way as a live host. Nothing is ever modified.

Standard library only. Python 3.10+. Default scan dirs for the permission checks are `/etc /bin /sbin /usr/bin /usr/sbin /usr/local/bin /usr/local/sbin`.

> Use only on systems you own or are authorized to audit.

## Install

```sh
git clone https://github.com/Linuxboii/krama.git
cd krama
pip install .
```

Or run in place with `python -m krama`.

## Usage

```sh
sudo krama                         # audit this machine (root needed for /etc/shadow)
krama --root /mnt/image            # audit a mounted image
krama --checks ssh,sysctl          # pick checks
krama --scan-dir /opt --scan-dir /srv   # different dirs for permission scans
krama --only-issues --json         # machine readable, only WARN/FAIL
```

Sample run against a deliberately weak image (the test fixture in `tests/fixture.py`, with its permission table applied; a few repetitive lines trimmed):

```
$ krama --root /mnt/image
krama 1.0.0  root: /mnt/image

FAIL  SSH root login                              PermitRootLogin yes (/etc/ssh/sshd_config)
FAIL  SSH password authentication                 PasswordAuthentication yes (/etc/ssh/sshd_config)
FAIL  SSH protocol version                        Protocol 2,1 (/etc/ssh/sshd_config)
FAIL  SSH empty passwords                         PermitEmptyPasswords yes (/etc/ssh/sshd_config)
WARN  SSH X11 forwarding                          X11Forwarding yes (/etc/ssh/sshd_config)
WARN  SSH MaxAuthTries                            MaxAuthTries 10 (/etc/ssh/sshd_config.d/10-tries.conf)
WARN  SSH Match blocks                            Match blocks present; per-user/host overrides were not evaluated
FAIL  World-writable files                        2 found: /etc/cron.d/job (-rw-rw-rw-), /usr/bin/backdoor (-rwsrwxrwx)
WARN  SUID/SGID binaries                          3 found, 1 not on the usual list: /usr/bin/backdoor (suid)
FAIL  UID 0 accounts                              non-root accounts with UID 0: toor
FAIL  Empty password field in /etc/passwd         no password required for: guest
FAIL  Empty passwords (shadow)                    accounts with no password: toor
WARN  Host firewall                               installed but not enabled at boot: ufw
WARN  Automatic security updates                  unattended-upgrades not installed
WARN  net.ipv4.ip_forward                         1 (/etc/sysctl.conf); want 0 - IP forwarding (fine on routers and
                                                  container hosts)
FAIL  net.ipv4.conf.all.accept_redirects          1 (/etc/sysctl.d/10-net.conf); want 0 - ICMP redirects can reroute
                                                  traffic
WARN  net.ipv4.conf.default.accept_redirects      not configured (ICMP redirects on new interfaces); want 0
...
FAIL  net.ipv4.tcp_syncookies                     0 (/etc/sysctl.conf); want 1 - SYN flood protection
...
WARN  kernel.randomize_va_space                   not configured (full ASLR); want 2

Remediation
  [FAIL] SSH root login
        Set 'PermitRootLogin no' in sshd_config and log in as a normal user.
  [FAIL] SSH password authentication
        Use key-based auth and set 'PasswordAuthentication no'.
  ...
  [FAIL] UID 0 accounts
        Give these accounts a unique non-zero UID or remove them; use sudo instead.
  [WARN] Host firewall
        Enable it, e.g. 'ufw enable' or 'systemctl enable --now nftables'.
  [WARN] Automatic security updates
        apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades
  [sysctl] add to /etc/sysctl.d/99-hardening.conf, then run 'sysctl --system':
        net.ipv4.ip_forward = 0
        net.ipv4.conf.all.accept_redirects = 0
        net.ipv4.conf.default.accept_redirects = 0
        ...
        kernel.randomize_va_space = 2

0 pass, 19 warn, 10 fail, 0 skipped
```

JSON (`--checks ssh,passwd --only-issues --json`, trimmed):

```json
{
  "root": "/mnt/image",
  "version": "1.0.0",
  "results": [
    {
      "check": "ssh.root_login",
      "title": "SSH root login",
      "status": "FAIL",
      "detail": "PermitRootLogin yes (/etc/ssh/sshd_config)",
      "remediation": "Set 'PermitRootLogin no' in sshd_config and log in as a normal user."
    }
  ]
}
```

### Exit codes

| code | meaning |
|---|---|
| 0 | every check passed or was skipped |
| 1 | at least one WARN, no FAIL |
| 2 | usage error |
| 3 | at least one FAIL |

### Notes

- The world-writable and SUID checks need real POSIX mode bits. If you run the tool on a host whose filesystem cannot represent them (for example, Windows reading an extracted image), those two checks are skipped rather than reporting nonsense.
- `ip_forward` and `accept_ra` are WARN rather than FAIL; routers, container hosts and SLAAC clients legitimately need them.

## Tests

```sh
python -m unittest -v
```

The tests build fake root filesystems in a temporary directory (`tests/fixture.py`) and point `--root` at them; permission bits come from a table so the results are the same on every OS.

## License

MIT, see [LICENSE](LICENSE).
