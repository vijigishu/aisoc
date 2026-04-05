import copy
import json
import re
from datetime import datetime, timezone
from typing import Any


IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
PORT_RE = re.compile(r"\bport\s+(\d{1,5})\b", re.IGNORECASE)
USER_PATTERNS = [
    re.compile(r"\bfor\s+(?:invalid user\s+)?([A-Za-z0-9_.@\\$-]+)", re.IGNORECASE),
    re.compile(r"\buser\s+([A-Za-z0-9_.@\\$-]+)", re.IGNORECASE),
]
FILE_PATTERNS = [
    re.compile(r"([A-Za-z]:\\[^\s,;]+)"),
    re.compile(r"(/\S+)"),
]
PROCESS_PATTERNS = [
    re.compile(r"\bprocess(?:_name)?[=: ]+([A-Za-z0-9_.-]+)", re.IGNORECASE),
    re.compile(r"\b([A-Za-z0-9_.-]+)\[\d+\]"),
]


def safe_get(mapping: Any, *keys: str) -> Any:
    current = mapping
    for key in keys:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def parse_int(value: Any) -> int | None:
    if value is None or value == "":
        return None
    try:
        return int(str(value))
    except (TypeError, ValueError):
        return None


def normalize_timestamp(value: Any) -> str:
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc).isoformat()

    if isinstance(value, str) and value.strip():
        raw = value.strip()
        candidates = [
            raw,
            raw.replace("Z", "+00:00"),
            raw.replace(" ", "T"),
        ]
        formats = [
            "%Y-%m-%dT%H:%M:%S.%f%z",
            "%Y-%m-%dT%H:%M:%S%z",
            "%Y-%m-%dT%H:%M:%S.%f",
            "%Y-%m-%dT%H:%M:%S",
            "%b %d %H:%M:%S",
        ]

        for candidate in candidates:
            try:
                parsed = datetime.fromisoformat(candidate)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat()
            except ValueError:
                pass

        for fmt in formats:
            try:
                parsed = datetime.strptime(raw, fmt)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(year=datetime.now(timezone.utc).year, tzinfo=timezone.utc)
                return parsed.astimezone(timezone.utc).isoformat()
            except ValueError:
                continue

    return datetime.now(timezone.utc).isoformat()


def extract_from_full_log(full_log: str) -> dict[str, Any]:
    text = full_log or ""
    ip_matches = IPV4_RE.findall(text)
    source_ip = None
    target_ip = None

    from_match = re.search(r"\bfrom\s+((?:\d{1,3}\.){3}\d{1,3})", text, re.IGNORECASE)
    to_match = re.search(r"\bto\s+((?:\d{1,3}\.){3}\d{1,3})", text, re.IGNORECASE)
    if from_match:
        source_ip = from_match.group(1)
    elif ip_matches:
        source_ip = ip_matches[0]

    if to_match:
        target_ip = to_match.group(1)
    elif len(ip_matches) > 1:
        target_ip = ip_matches[1]

    user = None
    for pattern in USER_PATTERNS:
        match = pattern.search(text)
        if match:
            user = match.group(1)
            break

    destination_port = None
    port_match = PORT_RE.search(text)
    if port_match:
        destination_port = parse_int(port_match.group(1))

    file_path = None
    for pattern in FILE_PATTERNS:
        match = pattern.search(text)
        if match:
            file_path = match.group(1)
            break

    process_name = None
    for pattern in PROCESS_PATTERNS:
        match = pattern.search(text)
        if match:
            process_name = match.group(1)
            break

    return {
        "source_ip": source_ip,
        "target_ip": target_ip,
        "user": user,
        "destination_port": destination_port,
        "file_path": file_path,
        "process_name": process_name,
    }


def classify_event_type(rule_description: str, full_log: str) -> str:
    text = f"{rule_description} {full_log}".lower()

    if "failed password" in text or "authentication failed" in text or "invalid user" in text:
        return "auth_failure"
    if "accepted password" in text or "authentication success" in text or "logged in" in text:
        return "auth_success"
    if "sudo" in text:
        return "sudo"
    if "file integrity" in text or "syscheck" in text or "modified file" in text or "file changed" in text:
        return "file_change"
    if "nmap" in text or "port scan" in text or "scan detected" in text:
        return "port_scan"
    if "malware" in text or "trojan" in text or "virus" in text or "ransomware" in text:
        return "malware"
    if "process" in text or "execve" in text or "command executed" in text or "started by" in text:
        return "process_execution"
    if "connection" in text or "connected" in text or "connection reset" in text or "tcp" in text:
        return "connection"
    return "other"


def normalize_wazuh_alert(alert: dict) -> dict:
    data = safe_get(alert, "data") or {}
    agent = safe_get(alert, "agent") or {}
    rule = safe_get(alert, "rule") or {}
    raw_log = str(alert.get("full_log") or "")
    extracted = extract_from_full_log(raw_log)

    source_ip = (
        data.get("srcip")
        or data.get("src_ip")
        or safe_get(data, "win", "eventdata", "ipAddress")
        or extracted["source_ip"]
    )
    target_ip = data.get("dstip") or data.get("dest_ip") or data.get("target_ip") or extracted["target_ip"]
    target_host = agent.get("name") or data.get("hostname") or safe_get(data, "system", "computer")
    user = (
        data.get("srcuser")
        or data.get("dstuser")
        or data.get("user")
        or safe_get(data, "win", "eventdata", "targetUserName")
        or extracted["user"]
    )
    process_name = (
        data.get("process")
        or data.get("process_name")
        or safe_get(data, "proc", "name")
        or safe_get(data, "win", "eventdata", "image")
        or extracted["process_name"]
    )
    file_path = (
        data.get("path")
        or data.get("file")
        or safe_get(alert, "syscheck", "path")
        or safe_get(data, "fim", "path")
        or extracted["file_path"]
    )
    destination_port = (
        parse_int(data.get("dstport"))
        or parse_int(data.get("dest_port"))
        or parse_int(data.get("destination_port"))
        or extracted["destination_port"]
    )
    rule_description = str(rule.get("description") or "")
    severity = parse_int(rule.get("level")) or 0

    return {
        "timestamp": normalize_timestamp(alert.get("timestamp")),
        "event_type": classify_event_type(rule_description, raw_log),
        "source_ip": source_ip,
        "target_ip": target_ip,
        "target_host": target_host,
        "user": user,
        "process_name": process_name,
        "file_path": file_path,
        "destination_port": destination_port,
        "rule_id": str(rule.get("id") or ""),
        "rule_description": rule_description,
        "severity": severity,
        "raw_log": raw_log,
        "original_alert": copy.deepcopy(alert),
    }


SAMPLE_ALERTS = [
    {
        "timestamp": "2026-04-02T18:45:29.461+0000",
        "rule": {
            "id": "5710",
            "level": 5,
            "description": "sshd: Attempt to login using a non-existent user",
        },
        "agent": {"name": "victim-ubuntu"},
        "data": {"srcip": "192.168.56.1", "srcuser": "fakeuser", "dstport": "58106"},
        "full_log": "Apr 02 18:45:29 victim-ubuntu sshd[85491]: Failed password for invalid user fakeuser from 192.168.56.1 port 58106 ssh2",
    },
    {
        "timestamp": "2026-04-03T08:11:00Z",
        "rule": {
            "id": "554",
            "level": 7,
            "description": "Integrity checksum changed",
        },
        "agent": {"name": "web-01"},
        "syscheck": {"path": "/etc/nginx/nginx.conf"},
        "full_log": "File integrity monitoring alert: modified file /etc/nginx/nginx.conf by process nginx",
    },
    {
        "timestamp": "2026-04-03T08:15:00Z",
        "rule": {
            "id": "91001",
            "level": 10,
            "description": "Network scan detected",
        },
        "agent": {"name": "sensor-01"},
        "data": {"dstip": "10.0.0.15"},
        "full_log": "Possible nmap scan from 10.10.10.5 to 10.0.0.15 port 443 detected",
    },
]


if __name__ == "__main__":
    normalized_examples = [normalize_wazuh_alert(alert) for alert in SAMPLE_ALERTS]
    print(json.dumps({"sample_alerts": SAMPLE_ALERTS, "normalized_outputs": normalized_examples}, indent=2))
