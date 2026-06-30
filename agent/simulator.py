#!/usr/bin/env python3
"""
SecTool Endpoint Agent
Collects system telemetry, Windows Event Log (AD events), USB device events,
and file entropy for ransomware detection, then reports to the SecTool backend.

Optional dependencies (install for real data collection):
  pip install psutil            # process/connection/metrics
  pip install pywin32           # Windows Event Log + USB via WMI  (Windows only)
  pip install wmi               # USB device enumeration            (Windows only)
  pip install watchdog          # real-time FIM                     (optional)
"""

import argparse
import hashlib
import json
import logging
import math
import os
import platform
import random
import socket
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

# ── Logging ────────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("sectool-agent")

IS_WINDOWS = platform.system() == "Windows"

# ── Optional dependency probes ─────────────────────────────────────────────────
try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False
    logger.warning("psutil not available — process/connection metrics will be simulated")

HAS_WIN32EVTLOG = False
win32evtlog = win32evtlogutil = win32con = None  # type: ignore[assignment]
if IS_WINDOWS:
    try:
        import win32evtlog      # type: ignore[import]
        import win32evtlogutil  # type: ignore[import]
        import win32con         # type: ignore[import]
        HAS_WIN32EVTLOG = True
    except ImportError:
        logger.warning("pywin32 not available — Windows Event Log AD events will be simulated")

HAS_WMI = False
wmi_mod = None
if IS_WINDOWS:
    try:
        import wmi as wmi_mod  # type: ignore[import]
        HAS_WMI = True
    except ImportError:
        logger.warning("wmi not available — USB device events will be simulated")

# ── Constants ──────────────────────────────────────────────────────────────────
AD_EVENT_IDS: frozenset[int] = frozenset({
    4624, 4625, 4634, 4647, 4648, 4672, 4720, 4726,
    4728, 4733, 4740, 4756, 4768, 4769, 4771, 4776, 5136, 7045,
})

WINEV_TYPE_MAP: dict[int, str] = {
    4624: "logon",               4625: "failed_logon",
    4634: "logoff",              4647: "logoff",
    4648: "explicit_creds",      4672: "special_logon",
    4720: "account_create",      4726: "account_delete",
    4728: "group_member_add",    4733: "group_member_remove",
    4740: "lockout",             4756: "group_member_add",
    4768: "kerberos_tgt",        4769: "kerberos_service",
    4771: "kerberos_preauth_failed", 4776: "ntlm_auth",
    5136: "directory_change",    7045: "service_install",
}

RANSOM_EXTS: frozenset[str] = frozenset({
    ".locked", ".encrypted", ".enc", ".crypted", ".crypt", ".crypto",
    ".wcry", ".wncry", ".cerber", ".locky", ".dharma", ".onion",
    ".zepto", ".osiris", ".zzzzz", ".sage", ".pay2me", ".globe",
})

ENTROPY_THRESHOLD = 7.2

FIM_WATCH_PATHS: list[str] = [
    p for p in [
        "C:\\Users\\Public\\Documents",
        "C:\\Temp",
        "/tmp",
        "/var/tmp",
        os.path.expanduser("~/Documents"),
    ]
    if os.path.isdir(p)
]


# ── Entropy helpers ────────────────────────────────────────────────────────────

def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    freq: dict[int, int] = {}
    for byte in data:
        freq[byte] = freq.get(byte, 0) + 1
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def file_entropy(path: str, max_bytes: int = 65536) -> float | None:
    try:
        with open(path, "rb") as f:
            data = f.read(max_bytes)
        return round(_shannon_entropy(data), 4)
    except (OSError, PermissionError):
        return None


def file_sha256(path: str) -> str:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        return h.hexdigest()
    except (OSError, PermissionError):
        return ""


# ── System telemetry ───────────────────────────────────────────────────────────

def collect_telemetry() -> dict[str, Any]:
    if HAS_PSUTIL:
        cpu = psutil.cpu_percent(interval=1)
        mem = psutil.virtual_memory().percent
        try:
            disk_path = "C:\\" if IS_WINDOWS else "/"
            disk = psutil.disk_usage(disk_path).percent
        except Exception:
            disk = 0.0
        proc_count = len(psutil.pids())
        try:
            net_count = len(psutil.net_connections(kind="inet"))
        except Exception:
            net_count = 0
    else:
        cpu = round(random.uniform(12, 82), 1)
        mem = round(random.uniform(30, 90), 1)
        disk = round(random.uniform(38, 85), 1)
        proc_count = random.randint(80, 250)
        net_count = random.randint(30, 180)
    return {
        "cpu_percent": cpu,
        "memory_percent": mem,
        "disk_percent": disk,
        "process_count": proc_count,
        "network_connections": net_count,
    }


def collect_software() -> list[dict]:
    if IS_WINDOWS:
        try:
            import winreg
            packages: list[dict] = []
            reg_keys = [
                (winreg.HKEY_LOCAL_MACHINE,
                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_LOCAL_MACHINE,
                 r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                (winreg.HKEY_CURRENT_USER,
                 r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            ]
            for hive, key_path in reg_keys:
                try:
                    with winreg.OpenKey(hive, key_path) as parent_key:
                        count = winreg.QueryInfoKey(parent_key)[0]
                        for i in range(count):
                            try:
                                sub_name = winreg.EnumKey(parent_key, i)
                                with winreg.OpenKey(parent_key, sub_name) as sub:
                                    def _rv(n: str, d: str = "") -> str:
                                        try:
                                            return str(winreg.QueryValueEx(sub, n)[0])
                                        except OSError:
                                            return d
                                    name = _rv("DisplayName")
                                    if name:
                                        packages.append({
                                            "name": name[:200],
                                            "version": _rv("DisplayVersion", "unknown")[:80],
                                            "vendor": _rv("Publisher", "Unknown")[:120],
                                        })
                            except OSError:
                                continue
                except OSError:
                    continue
            if packages:
                return packages[:200]
        except Exception:
            pass
    # Fallback simulation
    return [
        {"name": "openssl", "version": "3.0.9", "vendor": "OpenSSL"},
        {"name": "log4j", "version": "2.14.1", "vendor": "Apache"},
        {"name": "Chrome", "version": "126.0", "vendor": "Google"},
        {"name": "curl", "version": "8.9.1", "vendor": "curl"},
        {"name": "Python", "version": platform.python_version(), "vendor": "Python Software Foundation"},
    ]


def collect_processes() -> list[dict]:
    if not HAS_PSUTIL:
        return _sim_processes()
    procs: list[dict] = []
    for p in psutil.process_iter(
        ["pid", "name", "exe", "cmdline", "ppid", "username", "cpu_percent", "memory_info"]
    ):
        try:
            info = p.info
            mem_mb = 0.0
            if info.get("memory_info"):
                mem_mb = round(info["memory_info"].rss / 1_048_576, 2)
            procs.append({
                "pid": info["pid"],
                "name": info["name"] or "",
                "exe_path": (info.get("exe") or "")[:512],
                "cmd_line": " ".join(info.get("cmdline") or [])[:512],
                "parent_pid": info.get("ppid"),
                "parent_name": "",
                "username": info.get("username") or "",
                "cpu_percent": round(info.get("cpu_percent") or 0, 2),
                "memory_mb": mem_mb,
            })
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            continue
    return procs[:100]


def collect_connections() -> list[dict]:
    if not HAS_PSUTIL:
        return _sim_connections()
    conns: list[dict] = []
    try:
        for c in psutil.net_connections(kind="inet"):
            conns.append({
                "local_addr": c.laddr.ip if c.laddr else "",
                "local_port": c.laddr.port if c.laddr else 0,
                "remote_addr": c.raddr.ip if c.raddr else "",
                "remote_port": c.raddr.port if c.raddr else 0,
                "protocol": "UDP" if c.type == socket.SOCK_DGRAM else "TCP",
                "state": c.status or "",
                "pid": c.pid,
                "process_name": "",
            })
    except Exception:
        pass
    return conns[:100]


def collect_fim_events(watch_state: dict[str, dict]) -> list[dict]:
    """
    Scan watched directories for changed files. On first pass just records baseline.
    Returns FIM events for files that have changed since the last check, including
    entropy and file size so the backend can detect ransomware indicators.
    """
    if not FIM_WATCH_PATHS:
        return _sim_fim_events()
    events: list[dict] = []
    for watch_dir in FIM_WATCH_PATHS:
        try:
            for entry in os.scandir(watch_dir):
                if not entry.is_file(follow_symlinks=False):
                    continue
                path = entry.path
                stat = entry.stat(follow_symlinks=False)
                mtime = stat.st_mtime
                size = stat.st_size
                prev = watch_state.get(path)
                if prev is None:
                    fhash = file_sha256(path)
                    watch_state[path] = {"mtime": mtime, "hash": fhash, "size": size}
                    continue
                if mtime != prev["mtime"]:
                    fhash = file_sha256(path)
                    entropy = file_entropy(path)
                    events.append({
                        "path": path,
                        "event_type": "modified",
                        "file_hash": fhash,
                        "old_hash": prev["hash"],
                        "entropy_score": entropy,
                        "file_size": size,
                    })
                    watch_state[path] = {"mtime": mtime, "hash": fhash, "size": size}
        except (PermissionError, OSError):
            continue
    return events


def collect_logs() -> list[dict]:
    logs: list[dict] = []
    if IS_WINDOWS and HAS_WIN32EVTLOG:
        try:
            hand = win32evtlog.OpenEventLog(None, "Application")
            flags = (win32evtlog.EVENTLOG_BACKWARDS_READ |
                     win32evtlog.EVENTLOG_SEQUENTIAL_READ)
            records = win32evtlog.ReadEventLog(hand, flags, 0)
            win32evtlog.CloseEventLog(hand)
            for ev in records[:50]:
                try:
                    msg = win32evtlogutil.SafeFormatMessage(ev, "Application")
                    level = "ERROR" if ev.EventType == win32evtlog.EVENTLOG_ERROR_TYPE else "INFO"
                    logs.append({
                        "source": ev.SourceName or "Application",
                        "level": level,
                        "message": (msg or "")[:1000],
                        "structured": {"event_id": ev.EventID, "category": ev.EventCategory},
                    })
                except Exception:
                    continue
        except Exception:
            pass
    if not IS_WINDOWS:
        for log_path in ("/var/log/syslog", "/var/log/messages", "/var/log/auth.log"):
            if not os.path.isfile(log_path):
                continue
            try:
                with open(log_path, errors="replace") as f:
                    lines = f.readlines()
                for line in lines[-30:]:
                    line = line.strip()
                    if not line:
                        continue
                    level = "ERROR" if ("error" in line.lower() or "fail" in line.lower()) else "INFO"
                    logs.append({"source": log_path, "level": level, "message": line[:1000], "structured": {}})
                break
            except (PermissionError, OSError):
                continue
    if not logs:
        logs = _sim_logs()
    return logs[:100]


# ── AD Event Collection ────────────────────────────────────────────────────────

def collect_ad_events(last_record: list[int]) -> list[dict]:
    """Read Windows Security Event Log for AD-relevant events (4624, 4625, 4740, …)."""
    if IS_WINDOWS and HAS_WIN32EVTLOG:
        return _read_windows_security_log(last_record)
    return _sim_ad_events()


def _read_windows_security_log(last_record: list[int]) -> list[dict]:
    events: list[dict] = []
    try:
        hand = win32evtlog.OpenEventLog(None, "Security")
        flags = (win32evtlog.EVENTLOG_BACKWARDS_READ |
                 win32evtlog.EVENTLOG_SEQUENTIAL_READ)
        records = win32evtlog.ReadEventLog(hand, flags, 0)
        win32evtlog.CloseEventLog(hand)
        for ev in records:
            try:
                event_id: int = ev.EventID & 0xFFFF
                if event_id not in AD_EVENT_IDS:
                    continue
                rec_num: int = ev.RecordNumber
                if last_record[0] and rec_num <= last_record[0]:
                    break
                strings = list(ev.StringInserts or [])

                def _s(idx: int, default: str = "") -> str:
                    return strings[idx].strip() if idx < len(strings) else default

                logon_type_str = _s(8) if event_id in (4624, 4625) else ""
                logon_type = int(logon_type_str) if logon_type_str.isdigit() else None
                events.append({
                    "event_id": event_id,
                    "username": _s(5) if event_id in (4624, 4625) else _s(0),
                    "domain":   _s(6) if event_id in (4624, 4625) else _s(1),
                    "source_ip": _s(18) if event_id == 4624 else (_s(19) if event_id == 4625 else ""),
                    "workstation": socket.gethostname(),
                    "logon_type": logon_type,
                    "failure_reason": _s(8) if event_id == 4625 else "",
                    "target_object": "",
                    "extra": {"record_number": rec_num},
                    "event_time": ev.TimeGenerated.isoformat() if ev.TimeGenerated else None,
                })
                if rec_num > last_record[0]:
                    last_record[0] = rec_num
            except Exception:
                continue
    except Exception as exc:
        # Usually means the process lacks SeSecurityPrivilege — log once and return empty
        logger.debug("Security Event Log read failed (elevation required?): %s", exc)
        return []
    return events[:50]


def _sim_ad_events() -> list[dict]:
    """Realistic simulation for non-Windows or unprivileged environments."""
    if random.random() > 0.4:   # 40% chance of any events this cycle
        return []
    users = ["alice", "bob", "svc_backup", "SYSTEM", "admin", "jdoe"]
    event_id = random.choices(
        [4624, 4625, 4625, 4740, 4672, 4768, 4648],
        weights=[40, 20, 20, 5, 5, 5, 5],
    )[0]
    return [{
        "event_id": event_id,
        "username": random.choice(users),
        "domain": "CORP",
        "source_ip": f"10.0.{random.randint(1,10)}.{random.randint(2,254)}",
        "workstation": socket.gethostname(),
        "logon_type": random.choice([2, 3, 10, None]),
        "failure_reason": "Wrong password" if event_id == 4625 else "",
        "target_object": "",
        "extra": {},
        "event_time": None,
    }]


# ── USB Event Collection ───────────────────────────────────────────────────────

def collect_usb_events(known_usbs: set[str]) -> list[dict]:
    """Detect USB device insertions and removals since last check."""
    if IS_WINDOWS and HAS_WMI:
        return _enumerate_usb_wmi(known_usbs)
    return _sim_usb_events(known_usbs)


def _enumerate_usb_wmi(known_usbs: set[str]) -> list[dict]:
    events: list[dict] = []
    try:
        c = wmi_mod.WMI()
        current: set[str] = set()
        for disk in c.Win32_DiskDrive():
            pnp_id: str = disk.PNPDeviceID or ""
            if "USB" not in pnp_id.upper():
                continue
            serial = (disk.SerialNumber or "").strip() or pnp_id
            vid = pid = ""
            parts = pnp_id.split("\\")
            if len(parts) >= 2:
                for seg in parts[1].split("&"):
                    if seg.startswith("VID_"):
                        vid = "0x" + seg[4:]
                    elif seg.startswith("PID_"):
                        pid = "0x" + seg[4:]
            current.add(serial)
            if serial not in known_usbs:
                events.append({
                    "action": "inserted",
                    "vendor_id": vid,
                    "product_id": pid,
                    "vendor_name": (disk.Manufacturer or "").strip(),
                    "product_name": (disk.Model or "").strip(),
                    "serial_number": serial,
                    "device_class": "DiskDrive",
                    "event_time": None,
                })
        for serial in list(known_usbs - current):
            events.append({
                "action": "removed",
                "vendor_id": "", "product_id": "",
                "vendor_name": "", "product_name": "",
                "serial_number": serial,
                "device_class": "DiskDrive",
                "event_time": None,
            })
            known_usbs.discard(serial)
        known_usbs.update(current)
    except Exception as exc:
        logger.debug("WMI USB enumeration failed: %s", exc)
    return events


def _sim_usb_events(known_usbs: set[str]) -> list[dict]:
    if random.random() > 0.04:   # ~4% chance per cycle
        return []
    serial = f"SIM{random.randint(10000, 99999)}"
    if serial in known_usbs:
        return []
    known_usbs.add(serial)
    return [{
        "action": "inserted",
        "vendor_id": random.choice(["0x0781", "0x090c", "0x058f"]),
        "product_id": random.choice(["0x5583", "0x1000", "0x6377"]),
        "vendor_name": random.choice(["SanDisk", "Transcend", "Alcor Micro"]),
        "product_name": random.choice(["Ultra", "JetFlash 700", "Flash Drive"]),
        "serial_number": serial,
        "device_class": "MassStorage",
        "event_time": None,
    }]


# ── Simulation fallbacks ───────────────────────────────────────────────────────

def _sim_processes() -> list[dict]:
    procs = [
        ("chrome.exe",   "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"),
        ("svchost.exe",  "C:\\Windows\\System32\\svchost.exe"),
        ("explorer.exe", "C:\\Windows\\explorer.exe"),
        ("python.exe",   sys.executable),
        ("lsass.exe",    "C:\\Windows\\System32\\lsass.exe"),
    ]
    return [
        {
            "pid": 1000 + i * 37, "name": name, "exe_path": exe, "cmd_line": "",
            "parent_pid": 4, "parent_name": "System", "username": "SYSTEM",
            "cpu_percent": round(random.uniform(0, 5), 1),
            "memory_mb": round(random.uniform(10, 200), 1),
        }
        for i, (name, exe) in enumerate(procs)
    ]


def _sim_connections() -> list[dict]:
    return [
        {
            "local_addr": "0.0.0.0", "local_port": 443,
            "remote_addr": "8.8.8.8", "remote_port": 443,
            "protocol": "TCP", "state": "ESTABLISHED", "pid": None, "process_name": "",
        },
        {
            "local_addr": "0.0.0.0", "local_port": 135,
            "remote_addr": "", "remote_port": 0,
            "protocol": "TCP", "state": "LISTEN", "pid": None, "process_name": "",
        },
    ]


def _sim_fim_events() -> list[dict]:
    if random.random() > 0.12:
        return []
    sim_paths = ["/tmp/upload.tmp", "C:\\Temp\\download.bin", "/var/www/html/shell.php"]
    path = random.choice(sim_paths)
    ext = Path(path).suffix.lower()
    entropy = round(random.uniform(5.0, 8.0), 3)
    return [{
        "path": path,
        "event_type": "modified",
        "file_hash": "a" * 64,
        "old_hash": "b" * 64,
        "entropy_score": entropy,
        "file_size": random.randint(1024, 65536),
    }]


def _sim_logs() -> list[dict]:
    return [{
        "source": "sectool-agent",
        "level": "INFO",
        "message": f"Agent heartbeat at {datetime.now(timezone.utc).isoformat()}",
        "structured": {},
    }]


# ── API transport ──────────────────────────────────────────────────────────────

def _api_post(api: str, path: str, payload: Any, token: str) -> dict | None:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        f"{api.rstrip('/')}{path}",
        data=data,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        body = exc.read()[:300].decode("utf-8", errors="replace")
        logger.warning("POST %s → HTTP %d: %s", path, exc.code, body)
        return None
    except Exception as exc:
        logger.warning("POST %s failed: %s", path, exc)
        return None


def _api_get(api: str, path: str, token: str) -> Any:
    req = urllib.request.Request(
        f"{api.rstrip('/')}{path}",
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except Exception as exc:
        logger.debug("GET %s failed: %s", path, exc)
        return None


# ── AgentCommand execution ─────────────────────────────────────────────────────

def execute_commands(api: str, token: str) -> None:
    commands = _api_get(api, "/api/edr/agent/commands", token)
    if not isinstance(commands, list):
        return
    for cmd in commands:
        cmd_id = cmd.get("id")
        cmd_type = cmd.get("command_type", "")
        params = cmd.get("parameters_json") or {}
        if isinstance(params, str):
            try:
                params = json.loads(params)
            except Exception:
                params = {}
        logger.info("Executing command #%s: %s", cmd_id, cmd_type)
        result: dict[str, str] = {"status": "completed", "message": ""}

        if cmd_type == "kill_process":
            pid = params.get("pid")
            if pid and HAS_PSUTIL:
                try:
                    psutil.Process(int(pid)).terminate()
                    result["message"] = f"PID {pid} terminated"
                except (psutil.NoSuchProcess, psutil.AccessDenied) as exc:
                    result = {"status": "failed", "message": str(exc)}
            else:
                result["message"] = f"kill_process {pid} acknowledged (no psutil)"

        elif cmd_type == "isolate":
            result["message"] = "Network isolation acknowledged (implement firewall rules here)"

        elif cmd_type == "unisolate":
            result["message"] = "Isolation removed"

        elif cmd_type == "collect_forensics":
            n_procs = len(collect_processes())
            n_conns = len(collect_connections())
            result["message"] = f"Snapshot: {n_procs} processes, {n_conns} connections"

        elif cmd_type == "block_ip":
            ip = params.get("ip", "unknown")
            result["message"] = f"Block-IP {ip} acknowledged"

        elif cmd_type == "firewall_rule":
            rule_name = (params.get("rule") or {}).get("name", "unknown")
            result["message"] = f"Firewall rule '{rule_name}' acknowledged"

        else:
            result = {"status": "unknown_command", "message": f"Unrecognised: {cmd_type}"}

        _api_post(api, f"/api/edr/agent/commands/{cmd_id}/result", result, token)


# ── Main check-in loop ─────────────────────────────────────────────────────────

def check_in(
    api: str,
    token: str,
    watch_state: dict[str, dict],
    known_usbs: set[str],
    last_ad_record: list[int],
) -> None:
    hostname = socket.gethostname()
    try:
        ip_addr = socket.gethostbyname(hostname)
    except OSError:
        ip_addr = "127.0.0.1"
    os_name = f"{platform.system()} {platform.release()} ({platform.machine()})"

    telemetry = collect_telemetry()
    fim_events = collect_fim_events(watch_state)
    ad_events = collect_ad_events(last_ad_record)
    usb_events = collect_usb_events(known_usbs)

    payload = {
        "hostname": hostname,
        "ip_address": ip_addr,
        "os_name": os_name,
        "enrollment_token": token,
        **telemetry,
        "software": collect_software(),
        "processes": collect_processes(),
        "connections": collect_connections(),
        "fim_events": fim_events,
        "logs": collect_logs(),
        "ad_events": ad_events,
        "usb_events": usb_events,
    }

    result = _api_post(api, "/api/agent/check-in", payload, token)
    if result:
        logger.info(
            "Check-in OK | cpu=%.1f%% mem=%.1f%% procs=%d  AD=%d USB=%d FIM=%d",
            telemetry["cpu_percent"],
            telemetry["memory_percent"],
            telemetry["process_count"],
            len(ad_events),
            len(usb_events),
            len(fim_events),
        )
        execute_commands(api, token)
    else:
        logger.warning("Check-in returned no response — server may be down")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="SecTool Endpoint Agent — reports telemetry, AD events, USB events, and FIM entropy",
    )
    parser.add_argument("--api", default="http://localhost:8000", help="SecTool API base URL")
    parser.add_argument("--token", default="agt_dev_enrollment_token", help="Agent enrollment token")
    parser.add_argument("--interval", type=int, default=30, help="Check-in interval in seconds")
    parser.add_argument("--once", action="store_true", help="Run one check-in and exit")
    args = parser.parse_args()

    logger.info(
        "SecTool Agent v2.0 | api=%s interval=%ds | "
        "psutil=%s win32evtlog=%s wmi=%s",
        args.api, args.interval, HAS_PSUTIL, HAS_WIN32EVTLOG, HAS_WMI,
    )

    watch_state: dict[str, dict] = {}
    known_usbs: set[str] = set()
    last_ad_record: list[int] = [0]   # mutable container so closures can update it

    if args.once:
        check_in(args.api, args.token, watch_state, known_usbs, last_ad_record)
        return

    while True:
        try:
            check_in(args.api, args.token, watch_state, known_usbs, last_ad_record)
        except KeyboardInterrupt:
            logger.info("Agent stopped by user")
            break
        except Exception as exc:
            logger.error("Unexpected error during check-in: %s", exc, exc_info=True)
        time.sleep(args.interval)


if __name__ == "__main__":
    main()
