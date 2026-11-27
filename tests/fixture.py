"""Builds fake Linux filesystem trees for tests."""

import os
import stat
from pathlib import Path

from krama.fs import FS

WEAK = {
    "etc/ssh/sshd_config": (
        "# weak config\n"
        "Protocol 2,1\n"
        "PermitRootLogin yes\n"
        "PasswordAuthentication yes\n"
        "PermitEmptyPasswords yes\n"
        "X11Forwarding yes\n"
        "Include /etc/ssh/sshd_config.d/*.conf\n"
        "Match User backup\n"
        "    PasswordAuthentication no\n"
    ),
    "etc/ssh/sshd_config.d/10-tries.conf": "MaxAuthTries 10\nPermitRootLogin no\n",
    "etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "toor:x:0:0::/root:/bin/sh\n"
        "guest::1001:1001::/home/guest:/bin/sh\n"
    ),
    "etc/shadow": (
        "root:$6$salt$hash:19000:0:99999:7:::\n"
        "daemon:*:19000:0:99999:7:::\n"
        "toor::19000:0:99999:7:::\n"
        "locked:!:19000:0:99999:7:::\n"
    ),
    "etc/ufw/ufw.conf": "ENABLED=no\nLOGLEVEL=low\n",
    "etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Update-Package-Lists "1";\n'
                                          'APT::Periodic::Unattended-Upgrade "0";\n',
    "etc/sysctl.conf": "net.ipv4.ip_forward = 1\nnet.ipv4.tcp_syncookies=0\n",
    "etc/sysctl.d/10-net.conf": "net.ipv4.conf.all.accept_redirects = 1\n",
    "etc/hosts": "127.0.0.1 localhost\n",
    "usr/bin/passwd": "binary",
    "usr/bin/sudo": "binary",
    "usr/bin/backdoor": "binary",
    "usr/bin/ls": "binary",
    "etc/cron.d/job": "* * * * * root /bin/true\n",
}

WEAK_MODES = {
    "/usr/bin/passwd": stat.S_IFREG | 0o4755,
    "/usr/bin/sudo": stat.S_IFREG | 0o4755,
    "/usr/bin/backdoor": stat.S_IFREG | 0o4777,  # suid AND world-writable
    "/etc/cron.d/job": stat.S_IFREG | 0o666,
}

HARDENED = {
    "etc/ssh/sshd_config": (
        "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\nX11Forwarding no\n"
    ),
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n",
    "etc/shadow": "root:!:19000::::::\nalice:$y$j9T$abc$def:19000:0:99999:7:::\n",
    "etc/nftables.conf": "#!/usr/sbin/nft -f\nflush ruleset\ntable inet filter {\n}\n",
    "etc/systemd/system/multi-user.target.wants/nftables.service": "",
    "etc/apt/apt.conf.d/20auto-upgrades": 'APT::Periodic::Unattended-Upgrade "1";\n',
    "etc/sysctl.d/99-hardening.conf": "\n".join([
        "net.ipv4.ip_forward = 0",
        "net.ipv4.conf.all.accept_redirects = 0",
        "net.ipv4.conf.default.accept_redirects = 0",
        "net.ipv4.conf.all.secure_redirects = 0",
        "net.ipv4.conf.all.send_redirects = 0",
        "net.ipv4.conf.all.accept_source_route = 0",
        "net.ipv4.conf.all.rp_filter = 1",
        "net.ipv4.conf.all.log_martians = 1",
        "net.ipv4.icmp_echo_ignore_broadcasts = 1",
        "net.ipv4.icmp_ignore_bogus_error_responses = 1",
        "net.ipv4.tcp_syncookies = 1",
        "net.ipv6.conf.all.accept_redirects = 0",
        "net.ipv6.conf.all.accept_source_route = 0",
        "net.ipv6.conf.all.accept_ra = 0",
        "kernel.randomize_va_space = 2",
    ]) + "\n",
    "usr/bin/passwd": "binary",
    "usr/bin/ls": "binary",
}

HARDENED_MODES = {"/usr/bin/passwd": stat.S_IFREG | 0o4755}


def build(root, files):
    for rel, content in files.items():
        path = Path(root) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")


class ModeFS(FS):
    """FS whose permission bits come from a table, so tests behave the same on any OS."""

    posix_modes = True

    def __init__(self, root, modes):
        super().__init__(root)
        self.modes = modes

    def mode(self, vpath):
        if vpath in self.modes:
            return self.modes[vpath]
        real = os.lstat(self.real(vpath)).st_mode
        base = stat.S_IFDIR | 0o755 if stat.S_ISDIR(real) else stat.S_IFREG | 0o644
        return base
