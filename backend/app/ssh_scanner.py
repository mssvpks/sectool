"""SSH credentialed scanner — runs package/service/user/config checks via paramiko."""
import logging
import re
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# ── CVE signature database (extend as needed) ─────────────────────────────────
_PKG_SIGS: dict[str, list[tuple[str, str, float, str]]] = {
    "openssl":    [("CVE-2024-5535", "High", 7.5, "TLS memory read vulnerability"),
                   ("CVE-2023-0286", "High", 7.4, "Type confusion in X.400 address processing")],
    "openssh":    [("CVE-2024-6387", "Critical", 8.1, "Race condition in signal handler — regreSSHion")],
    "log4j":      [("CVE-2021-44228", "Critical", 10.0, "Remote code execution via JNDI lookup")],
    "log4j2":     [("CVE-2021-44228", "Critical", 10.0, "Remote code execution via JNDI lookup")],
    "xz-utils":   [("CVE-2024-3094", "Critical", 10.0, "Supply-chain backdoor in liblzma")],
    "xz":         [("CVE-2024-3094", "Critical", 10.0, "Supply-chain backdoor in liblzma")],
    "curl":       [("CVE-2023-38545", "Critical", 9.8, "Heap buffer overflow in SOCKS5 proxy handling")],
    "libcurl":    [("CVE-2023-38545", "Critical", 9.8, "Heap buffer overflow in SOCKS5 proxy handling")],
    "glibc":      [("CVE-2023-4911", "High", 7.8, "Buffer overflow in GNU C Library dynamic loader")],
    "libc6":      [("CVE-2023-4911", "High", 7.8, "Buffer overflow in GNU C Library dynamic loader")],
    "nginx":      [("CVE-2021-23017", "Critical", 9.4, "1-byte memory overwrite in resolver")],
    "apache2":    [("CVE-2021-41773", "Critical", 9.8, "Path traversal and RCE in Apache HTTP Server")],
    "httpd":      [("CVE-2021-41773", "Critical", 9.8, "Path traversal and RCE in Apache HTTP Server")],
    "bash":       [("CVE-2014-6271", "Critical", 9.8, "Shellshock — arbitrary code execution via env vars")],
    "python3":    [("CVE-2023-24329", "High", 7.5, "URL parsing bypass allows bypassing blocklist")],
    "python":     [("CVE-2023-24329", "High", 7.5, "URL parsing bypass allows bypassing blocklist")],
    "kernel":     [("CVE-2024-1086", "High", 7.8, "Use-after-free in netfilter nf_tables")],
    "linux-image": [("CVE-2024-1086", "High", 7.8, "Use-after-free in netfilter nf_tables")],
}

_SUSPICIOUS_CRONS = [
    (r"curl\s+.*(http|ftp)", "Cron job downloads via curl — potential backdoor"),
    (r"wget\s+.*(http|ftp)", "Cron job downloads via wget — potential backdoor"),
    (r"base64\s+-d", "Cron job decodes base64 payload"),
    (r"/tmp/\w+\.(sh|py|pl|rb)", "Cron job executes file from /tmp"),
    (r"bash\s+-[ci]", "Cron executes bash with -c/-i flag"),
    (r"python[23]?\s+-c", "Cron executes inline Python"),
]

_SUID_ALLOWED = {
    "/usr/bin/sudo", "/usr/bin/su", "/bin/su", "/usr/bin/passwd",
    "/usr/bin/chfn", "/usr/bin/chsh", "/usr/bin/newgrp", "/usr/bin/gpasswd",
    "/usr/lib/openssh/ssh-keysign", "/usr/bin/ssh-agent",
    "/usr/bin/pkexec", "/usr/bin/at", "/usr/bin/crontab",
    "/bin/ping", "/bin/ping6", "/usr/bin/ping", "/usr/bin/ping6",
    "/usr/bin/sudo", "/usr/sbin/pppd",
}


def _run(conn, cmd: str, timeout: int = 15) -> str:
    try:
        _, stdout, _ = conn.exec_command(cmd, timeout=timeout)
        return stdout.read().decode(errors="replace").strip()
    except Exception:
        return ""


def _parse_packages(raw: str) -> list[str]:
    """Parse package names from dpkg -l or rpm -qa output."""
    pkgs = []
    for line in raw.splitlines():
        line = line.strip()
        if line.startswith("ii ") or line.startswith("rc "):   # dpkg
            parts = line.split()
            if len(parts) >= 2:
                pkgs.append(parts[1].split(":")[0].lower())
        elif line and not line.startswith(("Name", "=", "+")):  # rpm
            pkgs.append(line.split("-")[0].lower())
    return pkgs


def scan_via_ssh(host: str, port: int, username: str, password: str | None = None,
                 key_data: str | None = None) -> dict[str, Any]:
    """
    Connect via SSH, run a full credentialed scan, return structured findings.
    Returns: {packages, services, users, sudoers, suid_files, crontabs, findings, os_info, errors}
    """
    import paramiko
    import io

    result: dict[str, Any] = {
        "os_info": {}, "packages": [], "services": [],
        "users": [], "sudoers": [], "suid_files": [], "crontabs": [],
        "findings": [], "errors": [],
    }

    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    try:
        connect_kwargs: dict = dict(hostname=host, port=port, username=username, timeout=20)
        if key_data:
            pkey = paramiko.RSAKey.from_private_key(io.StringIO(key_data))
            connect_kwargs["pkey"] = pkey
        elif password:
            connect_kwargs["password"] = password
        else:
            raise ValueError("No credential provided")

        client.connect(**connect_kwargs)

        # OS info
        uname = _run(client, "uname -a")
        os_release = _run(client, "cat /etc/os-release 2>/dev/null || cat /etc/redhat-release 2>/dev/null")
        kernel = _run(client, "uname -r")
        result["os_info"] = {"uname": uname, "release": os_release, "kernel": kernel}

        # Packages
        dpkg_out = _run(client, "dpkg -l 2>/dev/null")
        rpm_out = _run(client, "rpm -qa 2>/dev/null")
        raw_pkgs = dpkg_out or rpm_out
        packages = _parse_packages(raw_pkgs)
        result["packages"] = packages

        # Match packages against CVE signatures
        for pkg in packages:
            for sig_pkg, sigs in _PKG_SIGS.items():
                if sig_pkg in pkg or pkg in sig_pkg:
                    for cve, severity, cvss, description in sigs:
                        result["findings"].append({
                            "type": "package_cve",
                            "package": pkg,
                            "cve": cve,
                            "severity": severity,
                            "cvss": cvss,
                            "description": description,
                        })

        # Kernel CVE check
        if kernel:
            result["findings"].append({
                "type": "info",
                "title": f"Kernel version: {kernel}",
                "severity": "Info",
                "description": "Verify kernel has latest security patches applied.",
            })

        # Running services
        svc_out = _run(client, "systemctl list-units --type=service --state=running --no-pager --plain 2>/dev/null | head -60")
        result["services"] = [l.split()[0] for l in svc_out.splitlines() if l.strip() and not l.startswith("UNIT")]

        # Open ports
        ss_out = _run(client, "ss -tlnp 2>/dev/null || netstat -tlnp 2>/dev/null | head -40")
        for line in ss_out.splitlines():
            if "0.0.0.0:*" in line or ":::*" in line:
                parts = line.split()
                if len(parts) >= 4:
                    addr = parts[3] if len(parts) > 3 else ""
                    port_num = addr.split(":")[-1] if ":" in addr else ""
                    if port_num.isdigit() and int(port_num) not in (22, 80, 443, 8080, 8443):
                        result["findings"].append({
                            "type": "open_port",
                            "title": f"Unexpected open port: {addr}",
                            "severity": "Medium",
                            "description": f"Port {port_num} is listening on all interfaces. Verify this is intentional.",
                        })

        # Users and privilege escalation
        passwd = _run(client, "cat /etc/passwd")
        users = []
        for line in passwd.splitlines():
            parts = line.split(":")
            if len(parts) >= 4:
                uname_v, uid, gid, shell = parts[0], parts[2], parts[3], parts[-1]
                if shell not in ("/sbin/nologin", "/usr/sbin/nologin", "/bin/false", "/dev/null"):
                    users.append({"username": uname_v, "uid": uid, "shell": shell})
        result["users"] = users

        # Check for UID=0 accounts other than root
        for u in users:
            if u["uid"] == "0" and u["username"] != "root":
                result["findings"].append({
                    "type": "privilege_escalation",
                    "title": f"Non-root account with UID 0: {u['username']}",
                    "severity": "Critical",
                    "description": "This account has root privileges — potential backdoor or misconfiguration.",
                })

        # Sudoers
        sudoers_out = _run(client, "cat /etc/sudoers 2>/dev/null; cat /etc/sudoers.d/* 2>/dev/null")
        sudoers = []
        for line in sudoers_out.splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                sudoers.append(line)
                if "NOPASSWD" in line and "ALL" in line:
                    result["findings"].append({
                        "type": "sudo_misconfiguration",
                        "title": f"NOPASSWD sudo rule: {line[:100]}",
                        "severity": "High",
                        "description": "Passwordless sudo for ALL commands allows trivial privilege escalation.",
                    })
        result["sudoers"] = sudoers

        # SUID/SGID files
        suid_out = _run(client, "find / -perm -4000 -type f 2>/dev/null | head -40")
        suid_files = [f.strip() for f in suid_out.splitlines() if f.strip()]
        result["suid_files"] = suid_files
        for f in suid_files:
            if f not in _SUID_ALLOWED:
                result["findings"].append({
                    "type": "suid_file",
                    "title": f"Unexpected SUID file: {f}",
                    "severity": "High",
                    "description": "SUID binary not in known-good list — may allow privilege escalation.",
                })

        # Crontabs
        cron_out = _run(client, "crontab -l 2>/dev/null; cat /etc/cron* /var/spool/cron/crontabs/* 2>/dev/null | head -80")
        crons = [l.strip() for l in cron_out.splitlines() if l.strip() and not l.startswith("#")]
        result["crontabs"] = crons
        for cron in crons:
            for pattern, msg in _SUSPICIOUS_CRONS:
                if re.search(pattern, cron, re.IGNORECASE):
                    result["findings"].append({
                        "type": "suspicious_cron",
                        "title": f"Suspicious cron entry: {cron[:80]}",
                        "severity": "High",
                        "description": msg,
                    })

        # SSH config checks
        sshd_cfg = _run(client, "cat /etc/ssh/sshd_config 2>/dev/null")
        if "PermitRootLogin yes" in sshd_cfg:
            result["findings"].append({
                "type": "ssh_misconfiguration",
                "title": "SSH PermitRootLogin is enabled",
                "severity": "High",
                "description": "Root login via SSH should be disabled. Set PermitRootLogin no.",
            })
        if "PasswordAuthentication yes" in sshd_cfg:
            result["findings"].append({
                "type": "ssh_misconfiguration",
                "title": "SSH password authentication enabled",
                "severity": "Medium",
                "description": "Use key-based authentication and disable password auth to prevent brute-force attacks.",
            })

        # World-writable files in sensitive paths
        ww_out = _run(client, "find /etc /usr/bin /usr/sbin -perm -o+w -type f 2>/dev/null | head -20")
        for f in ww_out.splitlines():
            f = f.strip()
            if f:
                result["findings"].append({
                    "type": "world_writable",
                    "title": f"World-writable sensitive file: {f}",
                    "severity": "High",
                    "description": "Any user can modify this file — potential for privilege escalation or backdoor.",
                })

    except Exception as exc:
        result["errors"].append(str(exc))
        logger.warning("SSH scan failed for %s: %s", host, exc)
    finally:
        client.close()

    return result
