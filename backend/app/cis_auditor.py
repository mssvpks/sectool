"""SSH executor: uploads CIS script via SFTP, runs it, captures output and live logs."""
import json
import logging
import os
import socket
import threading
import time
from datetime import datetime
from queue import Queue
from typing import Dict

import paramiko
from sqlalchemy.orm import Session

from app.config import get_settings
from app.crypto_utils import decrypt
from app.database import SessionLocal
from app.models import CisAudit, CisHost

logger = logging.getLogger(__name__)

_log_streams: Dict[int, Queue] = {}
_lock = threading.Lock()


def _get_stream(audit_id: int) -> Queue:
    with _lock:
        if audit_id not in _log_streams:
            _log_streams[audit_id] = Queue()
        return _log_streams[audit_id]


def get_log_stream(audit_id: int) -> Queue:
    return _get_stream(audit_id)


def _push_log(audit_id: int, line: str):
    _get_stream(audit_id).put(line)


def _close_stream(audit_id: int):
    _get_stream(audit_id).put(None)


def _open_ssh(host: CisHost, db: Session, log_fn, sock=None, depth: int = 0):
    if depth > 5:
        raise RuntimeError("Jump host chain exceeds maximum depth (5)")

    jump_client = None
    if host.jump_host_id and sock is None:
        jump_host = db.query(CisHost).filter(CisHost.id == host.jump_host_id).first()
        if not jump_host:
            raise RuntimeError(f"Jump host #{host.jump_host_id} not found")
        log_fn(f"Connecting through jump host: {jump_host.name} ({jump_host.hostname}:{jump_host.port})")
        jump_client = _open_ssh(jump_host, db, log_fn, sock=None, depth=depth + 1)
        log_fn(f"Opening forwarding channel through {jump_host.name} to {host.hostname}:{host.port}...")
        transport = jump_client.get_transport()
        sock = transport.open_channel(
            kind="direct-tcpip",
            dest_addr=(host.hostname, host.port),
            src_addr=("127.0.0.1", 0),
            timeout=30,
        )

    password = decrypt(host.password_encrypted)
    client = paramiko.SSHClient()
    client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

    connect_kwargs = dict(
        username=host.username,
        password=password,
        timeout=30,
        allow_agent=False,
        look_for_keys=False,
        hostname=host.hostname,
        port=host.port,
    )
    if sock is not None:
        connect_kwargs["sock"] = sock

    try:
        client.connect(**connect_kwargs)
    except Exception:
        if jump_client:
            try:
                jump_client.close()
            except Exception:
                pass
        raise

    client._jump_client = jump_client  # type: ignore[attr-defined]
    return client


def _close_ssh(client):
    jump_client = getattr(client, "_jump_client", None)
    try:
        client.close()
    except Exception:
        pass
    if jump_client:
        try:
            jump_client.close()
        except Exception:
            pass


def _preflight_reachability(host: CisHost, db: Session, log_fn, timeout: float = 5.0):
    if not host.jump_host_id:
        log_fn(f"Pre-flight: testing TCP to {host.hostname}:{host.port}...")
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect((host.hostname, host.port))
            log_fn(f"Pre-flight: {host.hostname}:{host.port} is reachable.")
        except socket.timeout:
            raise RuntimeError(
                f"Cannot reach {host.hostname}:{host.port} (timeout). "
                "If this host is on an internal network, configure a Jump Host."
            )
        except ConnectionRefusedError:
            looks_private = host.hostname.startswith(("10.", "192.168.", "172.", "127."))
            hint = " This is a private IP — configure a Jump Host if it's only reachable via bastion." if looks_private else ""
            raise RuntimeError(f"Connection refused on {host.hostname}:{host.port}.{hint}")
        except socket.gaierror as exc:
            raise RuntimeError(f"Cannot resolve '{host.hostname}': {exc}")
        except OSError as exc:
            raise RuntimeError(f"Network error reaching {host.hostname}:{host.port}: {exc}")
        finally:
            try:
                s.close()
            except Exception:
                pass
        return

    jump = db.query(CisHost).filter(CisHost.id == host.jump_host_id).first()
    if not jump:
        raise RuntimeError(f"Jump host #{host.jump_host_id} not found.")

    log_fn(f"Pre-flight: testing {host.hostname}:{host.port} via bastion {jump.name}...")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect((jump.hostname, jump.port))
    except Exception as exc:
        raise RuntimeError(f"Cannot reach bastion {jump.hostname}:{jump.port}: {exc}")
    finally:
        try:
            s.close()
        except Exception:
            pass

    jump_client = paramiko.SSHClient()
    jump_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        jump_client.connect(
            hostname=jump.hostname, port=jump.port,
            username=jump.username, password=decrypt(jump.password_encrypted),
            timeout=timeout, allow_agent=False, look_for_keys=False,
        )
    except paramiko.AuthenticationException:
        raise RuntimeError(f"Auth to bastion {jump.name} failed — check stored credentials.")
    except Exception as exc:
        raise RuntimeError(f"Could not SSH to bastion {jump.name}: {exc}")

    try:
        transport = jump_client.get_transport()
        try:
            ch = transport.open_channel(
                kind="direct-tcpip",
                dest_addr=(host.hostname, host.port),
                src_addr=("127.0.0.1", 0),
                timeout=timeout,
            )
            ch.close()
            log_fn(f"Pre-flight: bastion can reach {host.hostname}:{host.port}.")
        except paramiko.ChannelException as exc:
            raise RuntimeError(
                f"Bastion {jump.name} cannot reach {host.hostname}:{host.port}: {exc}. "
                "Verify the target is running sshd and the bastion allows TCP forwarding."
            )
    finally:
        try:
            jump_client.close()
        except Exception:
            pass


def run_audit(audit_id: int, host_id: int, triggered_by: str = "manual"):
    db: Session = SessionLocal()
    audit = db.query(CisAudit).filter(CisAudit.id == audit_id).first()
    host = db.query(CisHost).filter(CisHost.id == host_id).first()
    log_buf = []

    def log(msg: str):
        line = f"[{datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')}] {msg}"
        log_buf.append(line)
        _push_log(audit_id, line)

    try:
        if not host:
            raise RuntimeError(f"Host {host_id} not found")

        log(f"Starting audit for '{host.name}' ({host.hostname}:{host.port})")
        log(f"Triggered by: {triggered_by}")

        settings = get_settings()
        script_path = settings.audit_script_path
        if not os.path.isabs(script_path):
            script_path = os.path.abspath(os.path.join(os.path.dirname(__file__), script_path))
        if not os.path.exists(script_path):
            raise RuntimeError(f"Audit script not found at: {script_path}")
        log(f"Using audit script: {script_path}")

        _preflight_reachability(host, db, log)

        log("Connecting via SSH...")
        client = _open_ssh(host, db, log)
        log("SSH connection established.")

        remote_path = f"/tmp/cis_audit_{int(time.time())}.sh"
        log(f"Uploading audit script to {remote_path}...")
        sftp = client.open_sftp()
        sftp.put(script_path, remote_path)
        sftp.chmod(remote_path, 0o755)
        sftp.close()
        log("Upload complete.")

        log("Checking for passwordless sudo...")
        _, stdout_s, _ = client.exec_command("sudo -n true 2>/dev/null && echo OK || echo NO")
        sudo_check = stdout_s.read().decode().strip()
        if sudo_check == "OK":
            cmd_prefix = "sudo "
            log("Passwordless sudo available.")
        elif host.username == "root":
            cmd_prefix = ""
            log("Running as root.")
        else:
            cmd_prefix = ""
            log("WARNING: no passwordless sudo — some checks may be inaccurate.")

        cmd = f"{cmd_prefix}bash {remote_path}"
        log(f"Executing: {cmd}")

        transport = client.get_transport()
        channel = transport.open_session()
        channel.exec_command(cmd)

        stdout_buf = b""
        stderr_buf = b""
        while True:
            if channel.recv_ready():
                stdout_buf += channel.recv(4096)
            if channel.recv_stderr_ready():
                data = channel.recv_stderr(4096)
                stderr_buf += data
                for line in data.decode(errors="replace").splitlines():
                    if line.strip():
                        log(f"[remote] {line}")
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            time.sleep(0.1)

        while channel.recv_ready():
            stdout_buf += channel.recv(4096)
        while channel.recv_stderr_ready():
            data = channel.recv_stderr(4096)
            stderr_buf += data
            for line in data.decode(errors="replace").splitlines():
                if line.strip():
                    log(f"[remote] {line}")

        exit_code = channel.recv_exit_status()
        log(f"Script finished with exit code {exit_code}.")
        client.exec_command(f"rm -f {remote_path}")
        _close_ssh(client)

        stdout_text = stdout_buf.decode(errors="replace").strip()
        if not stdout_text:
            raise RuntimeError("No JSON output received from audit script.")

        json_start = stdout_text.find("{")
        if json_start < 0:
            raise RuntimeError("No JSON found in script output.")
        json_text = stdout_text[json_start:]

        try:
            result = json.loads(json_text)
        except json.JSONDecodeError as exc:
            log(f"JSON parse error: {exc}")
            log(f"Raw stdout (first 500 chars): {stdout_text[:500]}")
            raise RuntimeError(f"Invalid JSON from audit script: {exc}")

        summary = result.get("summary", {})
        log(
            f"Audit summary: total={summary.get('total')} pass={summary.get('passed')} "
            f"fail={summary.get('failed')} warn={summary.get('warned')} score={summary.get('score_pct')}%"
        )

        audit.status = "success"
        audit.finished_at = datetime.utcnow()
        audit.total = summary.get("total", 0)
        audit.passed = summary.get("passed", 0)
        audit.failed = summary.get("failed", 0)
        audit.warned = summary.get("warned", 0)
        audit.score_pct = str(summary.get("score_pct", "0"))
        audit.raw_json = json.dumps(result)
        audit.log_output = "\n".join(log_buf)
        db.commit()
        log("Audit record saved.")

        if host.notify_email:
            try:
                from app.cis_email import send_audit_report_email
                log(f"Sending email report to {host.notify_email}...")
                send_audit_report_email(audit.id, host.notify_email, db)
                log("Email sent.")
            except Exception as exc:
                log(f"Email send failed: {exc}")

    except Exception as exc:
        log(f"ERROR: {exc}")
        if audit:
            audit.status = "failed"
            audit.finished_at = datetime.utcnow()
            audit.error_message = str(exc)
            audit.log_output = "\n".join(log_buf)
            db.commit()
    finally:
        _close_stream(audit_id)
        db.close()


def start_audit_async(host_id: int, triggered_by: str = "manual") -> int:
    db = SessionLocal()
    try:
        audit = CisAudit(host_id=host_id, status="running", triggered_by=triggered_by)
        db.add(audit)
        db.commit()
        db.refresh(audit)
        audit_id = audit.id
    finally:
        db.close()

    thread = threading.Thread(target=run_audit, args=(audit_id, host_id, triggered_by), daemon=True)
    thread.start()
    return audit_id
