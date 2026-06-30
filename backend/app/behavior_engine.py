"""Behavioral detection engine — evaluates process/network/file events against rules."""
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

logger = logging.getLogger(__name__)

# ── Built-in behavioral signatures (CrowdStrike-style) ────────────────────────

BUILTIN_RULES = [
    {
        "name": "Office spawning shell",
        "rule_type": "process",
        "severity": "Critical",
        "mitre_technique": "T1059",
        "conditions": [
            {"field": "parent_name", "op": "in", "value": ["winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "acrord32.exe"]},
            {"field": "name", "op": "in", "value": ["cmd.exe", "powershell.exe", "wscript.exe", "cscript.exe", "mshta.exe", "certutil.exe"]},
        ],
        "description": "Office application spawned a shell — common macro malware pattern (T1059)",
    },
    {
        "name": "Living-off-the-land binary network connection",
        "rule_type": "process",
        "severity": "High",
        "mitre_technique": "T1218",
        "conditions": [
            {"field": "name", "op": "in", "value": ["certutil.exe", "mshta.exe", "regsvr32.exe", "rundll32.exe", "msiexec.exe", "cmstp.exe"]},
        ],
        "description": "LOLBin execution — commonly abused for payload download/execute (T1218)",
    },
    {
        "name": "Credential dumping indicators",
        "rule_type": "process",
        "severity": "Critical",
        "mitre_technique": "T1003",
        "conditions": [
            {"field": "cmd_line", "op": "contains_any", "value": ["lsass", "sekurlsa", "mimikatz", "procdump", "comsvcs.dll,MiniDump"]},
        ],
        "description": "Command line contains credential dumping keywords (T1003)",
    },
    {
        "name": "Suspicious PowerShell encoding",
        "rule_type": "process",
        "severity": "High",
        "mitre_technique": "T1059.001",
        "conditions": [
            {"field": "name", "op": "eq", "value": "powershell.exe"},
            {"field": "cmd_line", "op": "contains_any", "value": ["-EncodedCommand", "-enc ", "-e ", "FromBase64String", "IEX", "Invoke-Expression"]},
        ],
        "description": "PowerShell executing encoded/obfuscated command (T1059.001)",
    },
    {
        "name": "Process running from temp directory",
        "rule_type": "process",
        "severity": "High",
        "mitre_technique": "T1036",
        "conditions": [
            {"field": "exe_path", "op": "contains_any", "value": ["\\Temp\\", "/tmp/", "\\AppData\\Local\\Temp\\", "\\Downloads\\"]},
        ],
        "description": "Executable running from temp/downloads directory — common malware staging location (T1036)",
    },
    {
        "name": "High CPU process — potential crypto miner",
        "rule_type": "process",
        "severity": "Medium",
        "mitre_technique": "T1496",
        "conditions": [
            {"field": "cpu_percent", "op": "gt", "value": 80},
            {"field": "name", "op": "not_in", "value": ["java", "node", "python", "python3", "mysqld", "postgres", "nginx"]},
        ],
        "description": "Process consuming >80% CPU — may be cryptominer or runaway process (T1496)",
    },
    {
        "name": "Outbound connection on uncommon port",
        "rule_type": "network",
        "severity": "Medium",
        "mitre_technique": "T1571",
        "conditions": [
            {"field": "remote_port", "op": "not_in", "value": [80, 443, 8080, 8443, 53, 25, 587, 465, 22, 21, 3389, 5985]},
            {"field": "state", "op": "eq", "value": "ESTABLISHED"},
        ],
        "description": "Outbound connection on non-standard port — possible C2 channel (T1571)",
    },
    {
        "name": "Connection to known malicious port range",
        "rule_type": "network",
        "severity": "High",
        "mitre_technique": "T1071",
        "conditions": [
            {"field": "remote_port", "op": "in", "value": [4444, 4445, 1337, 31337, 8888, 9001, 9999, 6666, 6667]},
        ],
        "description": "Connection to a port commonly used by reverse shells and C2 frameworks (T1071)",
    },
    {
        "name": "FIM — sensitive file modified",
        "rule_type": "file",
        "severity": "High",
        "mitre_technique": "T1565",
        "conditions": [
            {"field": "path", "op": "contains_any", "value": ["/etc/passwd", "/etc/shadow", "/etc/sudoers", "authorized_keys", "/etc/hosts", "sshd_config"]},
            {"field": "event_type", "op": "in", "value": ["modified", "created"]},
        ],
        "description": "Sensitive system file was modified — possible persistence or privilege escalation (T1565)",
    },
    {
        "name": "FIM — binary placed in system path",
        "rule_type": "file",
        "severity": "High",
        "mitre_technique": "T1574",
        "conditions": [
            {"field": "path", "op": "contains_any", "value": ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]},
            {"field": "event_type", "op": "in", "value": ["created"]},
        ],
        "description": "New binary created in system path — possible hijacking (T1574)",
    },
]


def _matches_condition(event: dict, condition: dict) -> bool:
    field = condition.get("field", "")
    op = condition.get("op", "eq")
    value = condition.get("value")
    event_val = event.get(field)

    if event_val is None:
        return False

    # Normalize to lowercase strings for comparison
    ev_str = str(event_val).lower() if not isinstance(event_val, (int, float)) else event_val

    if op == "eq":
        return ev_str == str(value).lower()
    elif op == "neq":
        return ev_str != str(value).lower()
    elif op == "in":
        return ev_str in [str(v).lower() for v in value]
    elif op == "not_in":
        return ev_str not in [str(v).lower() for v in value]
    elif op == "contains":
        return str(value).lower() in ev_str
    elif op == "contains_any":
        return any(str(v).lower() in ev_str for v in value)
    elif op == "regex":
        return bool(re.search(str(value), str(event_val), re.IGNORECASE))
    elif op == "gt":
        try:
            return float(event_val) > float(value)
        except (TypeError, ValueError):
            return False
    elif op == "lt":
        try:
            return float(event_val) < float(value)
        except (TypeError, ValueError):
            return False
    return False


def _rule_matches(rule: dict, event: dict) -> bool:
    """All conditions must match (AND logic)."""
    conditions = rule.get("conditions", [])
    if not conditions:
        return False
    return all(_matches_condition(event, c) for c in conditions)


def evaluate_process_event(process: dict, org_id: int, asset_id: int, db) -> list[dict]:
    """
    Evaluate a ProcessSnapshot-style dict against behavioral rules.
    Returns list of {rule_name, severity, mitre_technique, details} for each match.
    """
    from app.models import BehaviorRule, BehaviorEvent

    matches = []
    event = {
        "name": (process.get("name") or "").lower(),
        "exe_path": process.get("exe_path") or "",
        "cmd_line": process.get("cmd_line") or "",
        "parent_name": (process.get("parent_name") or "").lower(),
        "username": process.get("username") or "",
        "cpu_percent": float(process.get("cpu_percent") or 0),
        "memory_mb": float(process.get("memory_mb") or 0),
    }

    # Check against built-in rules
    for rule in BUILTIN_RULES:
        if rule["rule_type"] != "process":
            continue
        if _rule_matches(rule, event):
            ev = BehaviorEvent(
                organization_id=org_id,
                asset_id=asset_id,
                rule_name=rule["name"],
                event_type="process",
                severity=rule["severity"],
                mitre_technique=rule.get("mitre_technique"),
                details_json=json.dumps({
                    "process": process.get("name"),
                    "pid": process.get("pid"),
                    "parent": process.get("parent_name"),
                    "cmd_line": process.get("cmd_line", "")[:200],
                    "description": rule["description"],
                }),
            )
            db.add(ev)
            matches.append({"rule_name": rule["name"], "severity": rule["severity"],
                            "mitre_technique": rule.get("mitre_technique"), "description": rule["description"]})

    # Check against DB custom rules
    try:
        from sqlalchemy import select
        custom_rules = db.scalars(
            select(BehaviorRule).where(
                BehaviorRule.organization_id == org_id,
                BehaviorRule.rule_type == "process",
                BehaviorRule.enabled.is_(True),
            )
        ).all()
        for cr in custom_rules:
            conditions = json.loads(cr.conditions_json or "[]")
            if all(_matches_condition(event, c) for c in conditions):
                ev = BehaviorEvent(
                    organization_id=org_id,
                    asset_id=asset_id,
                    rule_id=cr.id,
                    rule_name=cr.name,
                    event_type="process",
                    severity=cr.severity,
                    mitre_technique=cr.mitre_technique,
                    details_json=json.dumps({"process": process.get("name"), "pid": process.get("pid")}),
                )
                db.add(ev)
                matches.append({"rule_name": cr.name, "severity": cr.severity, "mitre_technique": cr.mitre_technique})
    except Exception as exc:
        logger.warning("Custom rule eval failed: %s", exc)

    return matches


def evaluate_network_event(flow: dict, org_id: int, asset_id: int, db) -> list[dict]:
    from app.models import BehaviorEvent

    matches = []
    event = {
        "remote_port": int(flow.get("remote_port") or 0),
        "local_port": int(flow.get("local_port") or 0),
        "protocol": (flow.get("protocol") or "").upper(),
        "state": (flow.get("state") or "").upper(),
        "process_name": (flow.get("process_name") or "").lower(),
        "remote_addr": flow.get("remote_addr") or "",
    }

    for rule in BUILTIN_RULES:
        if rule["rule_type"] != "network":
            continue
        if _rule_matches(rule, event):
            ev = BehaviorEvent(
                organization_id=org_id,
                asset_id=asset_id,
                rule_name=rule["name"],
                event_type="network",
                severity=rule["severity"],
                mitre_technique=rule.get("mitre_technique"),
                details_json=json.dumps({
                    "remote": f"{flow.get('remote_addr')}:{flow.get('remote_port')}",
                    "process": flow.get("process_name"),
                    "state": flow.get("state"),
                    "description": rule["description"],
                }),
            )
            db.add(ev)
            matches.append({"rule_name": rule["name"], "severity": rule["severity"],
                            "mitre_technique": rule.get("mitre_technique")})
    return matches


def evaluate_fim_event(fim: dict, org_id: int, asset_id: int, db) -> list[dict]:
    from app.models import BehaviorEvent

    matches = []
    event = {
        "path": fim.get("path") or "",
        "event_type": (fim.get("event_type") or "").lower(),
    }

    for rule in BUILTIN_RULES:
        if rule["rule_type"] != "file":
            continue
        if _rule_matches(rule, event):
            ev = BehaviorEvent(
                organization_id=org_id,
                asset_id=asset_id,
                rule_name=rule["name"],
                event_type="file",
                severity=rule["severity"],
                mitre_technique=rule.get("mitre_technique"),
                details_json=json.dumps({
                    "path": fim.get("path"),
                    "event_type": fim.get("event_type"),
                    "file_hash": fim.get("file_hash"),
                    "description": rule["description"],
                }),
            )
            db.add(ev)
            matches.append({"rule_name": rule["name"], "severity": rule["severity"],
                            "mitre_technique": rule.get("mitre_technique")})
    return matches


def run_full_evaluation(asset_id: int, org_id: int, db) -> int:
    """Evaluate all recent events for an asset. Returns count of new behavior events."""
    from app.models import ProcessSnapshot, NetworkFlow, FimEvent
    from sqlalchemy import select
    from datetime import timedelta

    cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
    total = 0

    processes = db.scalars(
        select(ProcessSnapshot).where(ProcessSnapshot.asset_id == asset_id, ProcessSnapshot.captured_at >= cutoff)
    ).all()
    for p in processes:
        hits = evaluate_process_event({
            "name": p.name, "exe_path": p.exe_path, "cmd_line": p.cmd_line,
            "parent_name": p.parent_name, "username": p.username,
            "cpu_percent": p.cpu_percent, "memory_mb": p.memory_mb, "pid": p.pid,
        }, org_id, asset_id, db)
        total += len(hits)

    flows = db.scalars(
        select(NetworkFlow).where(NetworkFlow.asset_id == asset_id, NetworkFlow.captured_at >= cutoff)
    ).all()
    for f in flows:
        hits = evaluate_network_event({
            "remote_port": f.remote_port, "local_port": f.local_port,
            "protocol": f.protocol, "state": f.state,
            "process_name": f.process_name, "remote_addr": f.remote_addr,
        }, org_id, asset_id, db)
        total += len(hits)

    fim_events = db.scalars(
        select(FimEvent).where(FimEvent.asset_id == asset_id, FimEvent.captured_at >= cutoff)
    ).all()
    for fe in fim_events:
        hits = evaluate_fim_event({
            "path": fe.path, "event_type": fe.event_type, "file_hash": fe.file_hash,
        }, org_id, asset_id, db)
        total += len(hits)

    if total > 0:
        try:
            db.commit()
        except Exception:
            db.rollback()

    return total
