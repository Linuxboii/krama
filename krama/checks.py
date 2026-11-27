"""Individual hardening checks. Each returns a list of Result objects."""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass

from .fs import FS, is_sticky, is_world_writable

PASS, WARN, FAIL, SKIP = "PASS", "WARN", "FAIL", "SKIP"


@dataclass
class Result:
    check: str
    title: str
    status: str
    detail: str
    remediation: str = ""

    def to_dict(self) -> dict:
        return self.__dict__.copy()


# --------------------------------------------------------------------------- ssh

def parse_sshd_config(fs: FS, path: str = "/etc/ssh/sshd_config",
                      _depth: int = 0) -> dict[str, tuple[str, str]] | None:
    """Return {keyword_lower: (value, source_file)} using sshd first-match-wins rules.

    Parsing stops at the first Match block, since those settings are conditional.
    Include directives are followed (relative paths resolve under /etc/ssh).
    """
    text = fs.read(path)
    if text is None:
        return None
    values: dict[str, tuple[str, str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = re.split(r"\s+|=", line, maxsplit=1)
        key = parts[0].lower()
        val = parts[1].strip().strip('"') if len(parts) > 1 else ""
        if key == "match":
            values.setdefault("__match__", ("yes", path))
            break
        if key == "include" and _depth < 5:
            for pattern in val.split():
                if not pattern.startswith("/"):
                    pattern = "/etc/ssh/" + pattern
                for inc in _expand(fs, pattern):
                    sub = parse_sshd_config(fs, inc, _depth + 1) or {}
                    for k, v in sub.items():
                        values.setdefault(k, v)
            continue
        values.setdefault(key, (val, path))
    return values


def _expand(fs: FS, pattern: str) -> list[str]:
    if "*" not in pattern:
        return [pattern] if fs.exists(pattern) else []
    directory, _, name_glob = pattern.rpartition("/")
    rx = re.compile("^" + re.escape(name_glob).replace(r"\*", ".*") + "$")
    return [f"{directory}/{n}" for n in fs.listdir(directory) if rx.match(n)]


def check_ssh(fs: FS) -> list[Result]:
    cfg = parse_sshd_config(fs)
    if cfg is None:
        return [Result("ssh", "sshd_config", SKIP, "/etc/ssh/sshd_config not found")]
    out = []

    def get(key):
        return cfg.get(key, (None, None))

    val, src = get("permitrootlogin")
    v = (val or "").lower()
    if v == "no":
        out.append(Result("ssh.root_login", "SSH root login", PASS, f"PermitRootLogin no ({src})"))
    elif v == "yes":
        out.append(Result("ssh.root_login", "SSH root login", FAIL, f"PermitRootLogin yes ({src})",
                          "Set 'PermitRootLogin no' in sshd_config and log in as a normal user."))
    else:
        shown = val or "unset (default prohibit-password)"
        out.append(Result("ssh.root_login", "SSH root login", WARN, f"PermitRootLogin {shown}",
                          "Set 'PermitRootLogin no' unless root key logins are required."))

    val, src = get("passwordauthentication")
    v = (val or "").lower()
    if v == "no":
        out.append(Result("ssh.password_auth", "SSH password authentication", PASS,
                          f"PasswordAuthentication no ({src})"))
    elif v == "yes":
        out.append(Result("ssh.password_auth", "SSH password authentication", FAIL,
                          f"PasswordAuthentication yes ({src})",
                          "Use key-based auth and set 'PasswordAuthentication no'."))
    else:
        out.append(Result("ssh.password_auth", "SSH password authentication", WARN,
                          "PasswordAuthentication unset (defaults to yes)",
                          "Set 'PasswordAuthentication no' explicitly."))

    val, src = get("protocol")
    if val and "1" in val.replace(" ", "").split(","):
        out.append(Result("ssh.protocol", "SSH protocol version", FAIL, f"Protocol {val} ({src})",
                          "Remove SSHv1 support: 'Protocol 2' (or delete the line on OpenSSH >= 7.4)."))
    else:
        out.append(Result("ssh.protocol", "SSH protocol version", PASS,
                          f"Protocol {val} ({src})" if val else "Protocol 2 only (default)"))

    val, src = get("permitemptypasswords")
    if (val or "").lower() == "yes":
        out.append(Result("ssh.empty_passwords", "SSH empty passwords", FAIL,
                          f"PermitEmptyPasswords yes ({src})", "Set 'PermitEmptyPasswords no'."))
    else:
        out.append(Result("ssh.empty_passwords", "SSH empty passwords", PASS,
                          "PermitEmptyPasswords no" + (f" ({src})" if src else " (default)")))

    val, src = get("x11forwarding")
    if (val or "").lower() == "yes":
        out.append(Result("ssh.x11", "SSH X11 forwarding", WARN, f"X11Forwarding yes ({src})",
                          "Set 'X11Forwarding no' on servers that do not need it."))
    else:
        out.append(Result("ssh.x11", "SSH X11 forwarding", PASS,
                          "X11Forwarding no" + (f" ({src})" if src else " (default)")))

    val, src = get("maxauthtries")
    try:
        tries = int(val) if val else 6
    except ValueError:
        tries = 6
    status = PASS if tries <= 4 else WARN
    out.append(Result("ssh.max_auth_tries", "SSH MaxAuthTries", status,
                      f"MaxAuthTries {tries}" + (f" ({src})" if src else " (default)"),
                      "" if status == PASS else "Set 'MaxAuthTries 3' or 4 to slow brute forcing."))
    if "__match__" in cfg:
        out.append(Result("ssh.match", "SSH Match blocks", WARN,
                          "Match blocks present; per-user/host overrides were not evaluated",
                          "Review Match blocks manually for weaker settings."))
    return out


# ------------------------------------------------------------- file permissions

DEFAULT_SCAN_DIRS = ["/etc", "/bin", "/sbin", "/usr/bin", "/usr/sbin", "/usr/local/bin",
                     "/usr/local/sbin"]


NO_POSIX = "POSIX permission bits are not available on this host filesystem"


def check_world_writable(fs: FS, dirs: list[str], limit: int = 25) -> list[Result]:
    if not fs.posix_modes:
        return [Result("perm.world_writable", "World-writable files", SKIP, NO_POSIX)]
    found = []
    scanned = [d for d in dirs if fs.is_dir(d)]
    if not scanned:
        return [Result("perm.world_writable", "World-writable files", SKIP,
                       "none of the scan directories exist: " + ", ".join(dirs))]
    for d in scanned:
        for vpath, mode in fs.walk(d):
            if stat.S_ISLNK(mode):
                continue
            if is_world_writable(mode):
                if stat.S_ISDIR(mode) and is_sticky(mode):
                    continue  # e.g. /tmp-style directories
                found.append((vpath, mode))
    if not found:
        return [Result("perm.world_writable", "World-writable files", PASS,
                       f"none in {', '.join(scanned)}")]
    listing = ", ".join(f"{p} ({stat.filemode(m)})" for p, m in found[:limit])
    if len(found) > limit:
        listing += f", ... {len(found) - limit} more"
    return [Result("perm.world_writable", "World-writable files", FAIL,
                   f"{len(found)} found: {listing}",
                   "chmod o-w on each path; world-writable dirs need the sticky bit (chmod +t).")]


EXPECTED_SUID = {
    "passwd", "sudo", "su", "mount", "umount", "ping", "ping6", "chsh", "chfn", "newgrp",
    "gpasswd", "pkexec", "fusermount", "fusermount3", "unix_chkpwd", "ssh-keysign",
    "dbus-daemon-launch-helper", "crontab", "at", "expiry", "chage", "wall", "write",
    "ssh-agent", "pam_timestamp_check", "staprun", "Xorg.wrap", "polkit-agent-helper-1",
    "newuidmap", "newgidmap", "sg", "mount.nfs", "mount.cifs", "doas", "bsd-write",
    "utempter", "dotlockfile", "plocate", "locate", "mlocate",
}


def check_suid(fs: FS, dirs: list[str]) -> list[Result]:
    if not fs.posix_modes:
        return [Result("perm.suid", "SUID/SGID binaries", SKIP, NO_POSIX)]
    scanned = [d for d in dirs if fs.is_dir(d)]
    if not scanned:
        return [Result("perm.suid", "SUID/SGID binaries", SKIP, "no scan directories exist")]
    binaries = []
    for d in scanned:
        for vpath, mode in fs.walk(d):
            if stat.S_ISREG(mode) and mode & (stat.S_ISUID | stat.S_ISGID):
                kind = "suid" if mode & stat.S_ISUID else "sgid"
                binaries.append((vpath, kind))
    unexpected = [(p, k) for p, k in binaries if p.rsplit("/", 1)[-1] not in EXPECTED_SUID]
    expected = [p for p, k in binaries if p.rsplit("/", 1)[-1] in EXPECTED_SUID]
    if not binaries:
        return [Result("perm.suid", "SUID/SGID binaries", PASS, "none found")]
    if unexpected:
        detail = (f"{len(binaries)} found, {len(unexpected)} not on the usual list: "
                  + ", ".join(f"{p} ({k})" for p, k in unexpected))
        return [Result("perm.suid", "SUID/SGID binaries", WARN, detail,
                       "Confirm each is needed; remove the bit with chmod u-s / g-s otherwise.")]
    return [Result("perm.suid", "SUID/SGID binaries", PASS,
                   f"{len(binaries)} found, all expected: " + ", ".join(expected))]


# ---------------------------------------------------------------- accounts

def check_passwd(fs: FS) -> list[Result]:
    text = fs.read("/etc/passwd")
    if text is None:
        return [Result("accounts.uid0", "UID 0 accounts", SKIP, "/etc/passwd not found")]
    uid0, empty = [], []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) < 7:
            continue
        name, pw, uid = fields[0], fields[1], fields[2]
        if uid.strip() == "0" and name != "root":
            uid0.append(name)
        if pw == "":
            empty.append(name)
    out = []
    if uid0:
        out.append(Result("accounts.uid0", "UID 0 accounts", FAIL,
                          "non-root accounts with UID 0: " + ", ".join(uid0),
                          "Give these accounts a unique non-zero UID or remove them; use sudo instead."))
    else:
        out.append(Result("accounts.uid0", "UID 0 accounts", PASS, "only root has UID 0"))
    if empty:
        out.append(Result("accounts.passwd_empty", "Empty password field in /etc/passwd", FAIL,
                          "no password required for: " + ", ".join(empty),
                          "Set 'x' in the password field and manage passwords in /etc/shadow "
                          "(pwconv), then lock or set a password."))
    return out


def check_shadow(fs: FS) -> list[Result]:
    try:
        text = fs.read("/etc/shadow")
    except PermissionError:
        return [Result("accounts.empty_passwords", "Empty passwords (shadow)", SKIP,
                       "/etc/shadow not readable (run as root to include this check)")]
    if text is None:
        return [Result("accounts.empty_passwords", "Empty passwords (shadow)", SKIP,
                       "/etc/shadow not found")]
    empty = []
    for line in text.splitlines():
        fields = line.split(":")
        if len(fields) >= 2 and fields[0] and fields[1] == "":
            empty.append(fields[0])
    if empty:
        return [Result("accounts.empty_passwords", "Empty passwords (shadow)", FAIL,
                       "accounts with no password: " + ", ".join(empty),
                       "Lock them (passwd -l NAME) or set a password.")]
    return [Result("accounts.empty_passwords", "Empty passwords (shadow)", PASS,
                   "every account has a password hash or is locked")]


# ---------------------------------------------------------------- services

def _unit_enabled(fs: FS, unit: str) -> bool:
    for target in ("multi-user.target.wants", "sysinit.target.wants", "basic.target.wants",
                   "timers.target.wants", "network-pre.target.wants"):
        for base in ("/etc/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system"):
            if fs.exists(f"{base}/{target}/{unit}"):
                return True
    return False


def check_firewall(fs: FS) -> list[Result]:
    enabled, present = [], []

    ufw = fs.read("/etc/ufw/ufw.conf")
    if ufw is not None:
        present.append("ufw")
        if re.search(r"^\s*ENABLED\s*=\s*yes\b", ufw, re.MULTILINE | re.IGNORECASE):
            enabled.append("ufw")

    if fs.exists("/etc/firewalld/firewalld.conf") or fs.exists("/usr/lib/firewalld"):
        present.append("firewalld")
        if _unit_enabled(fs, "firewalld.service"):
            enabled.append("firewalld")

    nft = fs.read("/etc/nftables.conf") or fs.read("/etc/sysconfig/nftables.conf")
    if nft is not None:
        present.append("nftables")
        has_rules = re.search(r"^\s*(table|include)\s", nft, re.MULTILINE)
        if has_rules and _unit_enabled(fs, "nftables.service"):
            enabled.append("nftables")

    for rules in ("/etc/iptables/rules.v4", "/etc/sysconfig/iptables"):
        text = fs.read(rules)
        if text is not None:
            present.append("iptables")
            if re.search(r"^-A\s", text, re.MULTILINE) or re.search(r":INPUT (DROP|REJECT)", text):
                if (_unit_enabled(fs, "netfilter-persistent.service")
                        or _unit_enabled(fs, "iptables.service")):
                    enabled.append("iptables")
            break

    if enabled:
        return [Result("net.firewall", "Host firewall", PASS, "enabled: " + ", ".join(enabled))]
    if present:
        return [Result("net.firewall", "Host firewall", WARN,
                       "installed but not enabled at boot: " + ", ".join(sorted(set(present))),
                       "Enable it, e.g. 'ufw enable' or 'systemctl enable --now nftables'.")]
    return [Result("net.firewall", "Host firewall", FAIL, "no ufw, firewalld, nftables or iptables "
                   "configuration found", "Install and enable a host firewall (ufw, firewalld or nftables).")]


def check_auto_updates(fs: FS) -> list[Result]:
    apt_files = fs.glob("/etc/apt/apt.conf.d")
    if apt_files or fs.is_dir("/etc/apt"):
        merged = "\n".join(fs.read(p) or "" for p in apt_files)
        m = re.search(r'APT::Periodic::Unattended-Upgrade\s+"(\d+)"', merged)
        if m and m.group(1) != "0":
            return [Result("updates.auto", "Automatic security updates", PASS,
                           "APT::Periodic::Unattended-Upgrade enabled")]
        installed = fs.exists("/usr/bin/unattended-upgrade") or fs.exists(
            "/etc/apt/apt.conf.d/50unattended-upgrades")
        return [Result("updates.auto", "Automatic security updates", WARN,
                       "unattended-upgrades " + ("installed but not enabled" if installed else "not installed"),
                       "apt install unattended-upgrades && dpkg-reconfigure -plow unattended-upgrades")]
    dnf = fs.read("/etc/dnf/automatic.conf")
    if dnf is not None or fs.is_dir("/etc/dnf") or fs.is_dir("/etc/yum.repos.d"):
        applies = dnf is not None and re.search(r"^\s*apply_updates\s*=\s*(yes|true|1)", dnf,
                                                re.MULTILINE | re.IGNORECASE)
        timer = any(_unit_enabled(fs, t) for t in ("dnf-automatic.timer",
                                                  "dnf-automatic-install.timer"))
        if timer and (applies or _unit_enabled(fs, "dnf-automatic-install.timer")):
            return [Result("updates.auto", "Automatic security updates", PASS,
                           "dnf-automatic timer enabled and applying updates")]
        return [Result("updates.auto", "Automatic security updates", WARN,
                       "dnf-automatic " + ("configured but timer disabled" if dnf else "not installed")
                       + ("" if applies else ", apply_updates is off"),
                       "dnf install dnf-automatic; set apply_updates = yes; "
                       "systemctl enable --now dnf-automatic.timer")]
    return [Result("updates.auto", "Automatic security updates", SKIP,
                   "no apt or dnf configuration found")]


# ---------------------------------------------------------------- sysctl

SYSCTL_EXPECTED: list[tuple[str, set[str], str, str]] = [
    # key, accepted values, status if wrong, why
    ("net.ipv4.ip_forward", {"0"}, WARN, "IP forwarding (fine on routers and container hosts)"),
    ("net.ipv4.conf.all.accept_redirects", {"0"}, FAIL, "ICMP redirects can reroute traffic"),
    ("net.ipv4.conf.default.accept_redirects", {"0"}, FAIL, "ICMP redirects on new interfaces"),
    ("net.ipv4.conf.all.secure_redirects", {"0"}, WARN, "redirects from listed gateways"),
    ("net.ipv4.conf.all.send_redirects", {"0"}, FAIL, "hosts should not send redirects"),
    ("net.ipv4.conf.all.accept_source_route", {"0"}, FAIL, "source-routed packets"),
    ("net.ipv4.conf.all.rp_filter", {"1", "2"}, WARN, "reverse path filtering (anti-spoofing)"),
    ("net.ipv4.conf.all.log_martians", {"1"}, WARN, "log impossible source addresses"),
    ("net.ipv4.icmp_echo_ignore_broadcasts", {"1"}, WARN, "smurf amplification"),
    ("net.ipv4.icmp_ignore_bogus_error_responses", {"1"}, WARN, "bogus ICMP error log spam"),
    ("net.ipv4.tcp_syncookies", {"1"}, FAIL, "SYN flood protection"),
    ("net.ipv6.conf.all.accept_redirects", {"0"}, FAIL, "IPv6 ICMP redirects"),
    ("net.ipv6.conf.all.accept_source_route", {"0"}, FAIL, "IPv6 source routing"),
    ("net.ipv6.conf.all.accept_ra", {"0"}, WARN, "router advertisements (needed for SLAAC)"),
    ("kernel.randomize_va_space", {"2"}, FAIL, "full ASLR"),
]

SYSCTL_DIRS = ["/usr/lib/sysctl.d", "/lib/sysctl.d", "/run/sysctl.d", "/etc/sysctl.d"]


def read_sysctl_config(fs: FS) -> dict[str, tuple[str, str]]:
    """Merge sysctl config in systemd-sysctl order (later wins; /etc/sysctl.conf last)."""
    by_name: dict[str, str] = {}
    for d in SYSCTL_DIRS:
        for p in fs.glob(d, ".conf"):
            by_name[p.rsplit("/", 1)[-1]] = p  # /etc overrides same-named files
    files = [by_name[n] for n in sorted(by_name)] + ["/etc/sysctl.conf"]
    values: dict[str, tuple[str, str]] = {}
    for p in files:
        text = fs.read(p)
        if not text:
            continue
        for line in text.splitlines():
            line = line.strip()
            if not line or line[0] in "#;" or "=" not in line:
                continue
            k, v = line.split("=", 1)
            k = k.strip().lstrip("-").replace("/", ".")
            values[k] = (v.strip(), p)
    return values


def check_sysctl(fs: FS) -> list[Result]:
    config = read_sysctl_config(fs)
    live_root = fs.is_dir("/proc/sys")
    out = []
    for key, good, bad_status, why in SYSCTL_EXPECTED:
        value, source = None, None
        if live_root:
            live = fs.read("/proc/sys/" + key.replace(".", "/"))
            if live is not None:
                value, source = live.strip(), "live"
        if value is None and key in config:
            value, source = config[key]
        want = "/".join(sorted(good))
        fix = f"Add '{key} = {sorted(good)[0]}' to /etc/sysctl.d/99-hardening.conf, then run 'sysctl --system'."
        if value is None:
            out.append(Result("sysctl." + key, key, WARN, f"not configured ({why}); want {want}", fix))
        elif value in good:
            out.append(Result("sysctl." + key, key, PASS, f"{value} ({source})"))
        else:
            out.append(Result("sysctl." + key, key, bad_status,
                              f"{value} ({source}); want {want} - {why}", fix))
    return out


ALL_CHECKS = ["ssh", "world-writable", "suid", "passwd", "shadow", "firewall", "updates", "sysctl"]


def run_checks(fs: FS, selected: list[str], scan_dirs: list[str]) -> list[Result]:
    results: list[Result] = []
    table = {
        "ssh": lambda: check_ssh(fs),
        "world-writable": lambda: check_world_writable(fs, scan_dirs),
        "suid": lambda: check_suid(fs, scan_dirs),
        "passwd": lambda: check_passwd(fs),
        "shadow": lambda: check_shadow(fs),
        "firewall": lambda: check_firewall(fs),
        "updates": lambda: check_auto_updates(fs),
        "sysctl": lambda: check_sysctl(fs),
    }
    for name in selected:
        results.extend(table[name]())
    return results
