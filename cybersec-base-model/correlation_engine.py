from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Any
import uuid


WINDOWS_MINUTES = {
    "brute_force": 5,
    "compromise": 10,
    "escalation": 3,
    "recon": 5,
    "file": 30,
    "execution": 30,
    "generic": 15,
}

AUTO_CLOSE_MINUTES = {
    "auth": 15,
    "user": 10,
    "recon": 15,
    "file": 60,
    "execution": 60,
    "generic": 30,
}

THRESHOLDS = {
    "brute_force_failures": 10,
    "password_spray_failures": 10,
    "password_spray_users": 5,
    "recon_ports": 20,
    "recon_targets": 10,
}

CRITICAL_FILES = {
    "/etc/passwd",
    "/etc/shadow",
    "/etc/sudoers",
    "/etc/ssh/sshd_config",
    "/etc/group",
    "/etc/gshadow",
}

SUSPICIOUS_PROCESS_NAMES = ("bash", "sh", "nc", "netcat", "powershell", "curl", "wget")
SUSPICIOUS_PATH_PREFIXES = ("/tmp/", "/var/tmp/", "/dev/shm/")

SEVERITY_ORDER = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def parse_timestamp(value: Any) -> datetime:
    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if not value:
        return now_utc()

    raw = str(value).strip()
    if raw.endswith("Z"):
        raw = raw[:-1] + "+00:00"

    try:
        parsed = datetime.fromisoformat(raw)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return now_utc()


def isoformat_utc(value: Any) -> str:
    return parse_timestamp(value).isoformat()


def make_incident_id() -> str:
    return f"INC-{uuid.uuid4().hex[:10].upper()}"


def max_severity(*values: str) -> str:
    chosen = "low"
    best_rank = 0
    for value in values:
        rank = SEVERITY_ORDER.get(str(value or "").lower(), 0)
        if rank > best_rank:
            best_rank = rank
            chosen = str(value).lower()
    return chosen


def _list_unique(values: list[Any]) -> list[Any]:
    seen: set[Any] = set()
    unique: list[Any] = []
    for value in values:
        if value in (None, "", "N/A"):
            continue
        if value in seen:
            continue
        seen.add(value)
        unique.append(value)
    return unique


def _scope_value(alert: dict[str, Any], key: str) -> str:
    value = alert.get(key)
    return str(value).strip() if value not in (None, "") else "unknown"


def get_correlation_scope(alert: dict[str, Any]) -> dict[str, Any]:
    event_type = str(alert.get("event_type") or "other")
    source_ip = _scope_value(alert, "source_ip")
    target_host = _scope_value(alert, "target_host")
    user = _scope_value(alert, "user")
    file_path = _scope_value(alert, "file_path")
    process_name = _scope_value(alert, "process_name")
    rule_id = _scope_value(alert, "rule_id")

    if event_type in {"auth_failure", "auth_success"} and source_ip != "unknown" and target_host != "unknown":
        return {
            "family": "auth",
            "correlation_key": f"auth|{source_ip}|{target_host}",
            "window_minutes": WINDOWS_MINUTES["compromise"],
            "query": {
                "event_type": {"$in": ["auth_failure", "auth_success"]},
                "source_ip": None if source_ip == "unknown" else source_ip,
                "target_host": None if target_host == "unknown" else target_host,
            },
        }

    if event_type == "sudo" and target_host != "unknown" and user != "unknown":
        return {
            "family": "user",
            "correlation_key": f"user|{target_host}|{user}",
            "window_minutes": WINDOWS_MINUTES["escalation"],
            "query": {
                "event_type": {"$in": ["auth_success", "sudo"]},
                "target_host": None if target_host == "unknown" else target_host,
                "user": None if user == "unknown" else user,
            },
        }

    if event_type in {"connection", "port_scan"} and source_ip != "unknown":
        return {
            "family": "recon",
            "correlation_key": f"recon|{source_ip}",
            "window_minutes": WINDOWS_MINUTES["recon"],
            "query": {
                "event_type": {"$in": ["connection", "port_scan"]},
                "source_ip": None if source_ip == "unknown" else source_ip,
            },
        }

    if event_type == "file_change" and target_host != "unknown":
        file_key = file_path if file_path != "unknown" else "*"
        return {
            "family": "file",
            "correlation_key": f"file|{target_host}|{file_key}",
            "window_minutes": WINDOWS_MINUTES["file"],
            "query": {
                "event_type": "file_change",
                "target_host": None if target_host == "unknown" else target_host,
                "file_path": None if file_path == "unknown" else file_path,
            },
        }

    if event_type in {"malware", "process_execution"} and target_host != "unknown":
        process_key = process_name if process_name != "unknown" else file_path
        process_key = process_key if process_key != "unknown" else "generic"
        return {
            "family": "execution",
            "correlation_key": f"execution|{target_host}|{process_key}",
            "window_minutes": WINDOWS_MINUTES["execution"],
            "query": {
                "event_type": {"$in": ["malware", "process_execution"]},
                "target_host": None if target_host == "unknown" else target_host,
                "$or": [
                    {"process_name": None if process_name == "unknown" else process_name},
                    {"file_path": None if file_path == "unknown" else file_path},
                ],
            },
        }

    return {
        "family": "generic",
        "correlation_key": f"generic|{event_type}|{target_host}|{source_ip}|{rule_id}",
        "window_minutes": WINDOWS_MINUTES["generic"],
        "query": {
            "event_type": event_type,
            "rule_id": None if rule_id == "unknown" else rule_id,
            "target_host": None if target_host == "unknown" else target_host,
            "source_ip": None if source_ip == "unknown" else source_ip,
        },
    }


def build_recent_alerts_query(scope: dict[str, Any], alert_timestamp: str) -> dict[str, Any]:
    cutoff = parse_timestamp(alert_timestamp) - timedelta(minutes=int(scope["window_minutes"]))
    query: dict[str, Any] = {"timestamp": {"$gte": cutoff.isoformat()}}

    for key, value in scope["query"].items():
        if key == "$or":
            or_conditions = [condition for condition in value if list(condition.values())[0] is not None]
            if or_conditions:
                query["$or"] = or_conditions
            continue
        if value is None:
            continue
        query[key] = value

    return query


def _has_success_after_failures(alerts: list[dict[str, Any]]) -> bool:
    ordered = sorted(alerts, key=lambda alert: parse_timestamp(alert.get("timestamp")))
    seen_failure = False
    for alert in ordered:
        event_type = str(alert.get("event_type") or "")
        if event_type == "auth_failure":
            seen_failure = True
        elif event_type == "auth_success" and seen_failure:
            return True
    return False


def _within_minutes(alerts: list[dict[str, Any]], minutes: int) -> list[dict[str, Any]]:
    if not alerts:
        return []
    latest_time = max(parse_timestamp(alert.get("timestamp")) for alert in alerts)
    cutoff = latest_time - timedelta(minutes=minutes)
    return [alert for alert in alerts if parse_timestamp(alert.get("timestamp")) >= cutoff]


def _severity_for_level(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def classify_incident(scope: dict[str, Any], alerts: list[dict[str, Any]]) -> dict[str, Any]:
    family = str(scope["family"])
    latest = max(alerts, key=lambda alert: parse_timestamp(alert.get("timestamp")))
    latest_level = int(latest.get("severity") or 0)
    latest_event_type = str(latest.get("event_type") or "other")

    if family == "auth":
        brute_force_window = _within_minutes(alerts, WINDOWS_MINUTES["brute_force"])
        compromise_window = _within_minutes(alerts, WINDOWS_MINUTES["compromise"])
        failures = [alert for alert in brute_force_window if alert.get("event_type") == "auth_failure"]
        failures_for_compromise = [alert for alert in compromise_window if alert.get("event_type") == "auth_failure"]
        successes = [alert for alert in compromise_window if alert.get("event_type") == "auth_success"]
        users = {str(alert.get("user")).strip() for alert in brute_force_window if alert.get("user")}

        if len(failures) >= THRESHOLDS["password_spray_failures"] and len(users) >= THRESHOLDS["password_spray_users"]:
            return {
                "incident_type": "Password Spray",
                "severity": "critical" if len(failures) >= 25 else "high",
                "confidence": "high",
            }
        if len(failures_for_compromise) >= THRESHOLDS["brute_force_failures"] and _has_success_after_failures(compromise_window):
            return {
                "incident_type": "Account Compromise",
                "severity": "critical",
                "confidence": "high",
            }
        if len(failures) >= THRESHOLDS["brute_force_failures"]:
            return {
                "incident_type": "Brute Force",
                "severity": "high" if len(failures) >= 25 else "medium",
                "confidence": "high",
            }
        if successes:
            return {
                "incident_type": "Authentication Success",
                "severity": max_severity(_severity_for_level(latest_level), "low"),
                "confidence": "medium",
            }
        return {
            "incident_type": "Authentication Failure",
            "severity": max_severity(_severity_for_level(latest_level), "medium" if len(failures) >= 3 else "low"),
            "confidence": "medium",
        }

    if family == "user":
        escalation_window = _within_minutes(alerts, WINDOWS_MINUTES["escalation"])
        event_types = {str(alert.get("event_type") or "") for alert in escalation_window}
        if "sudo" in event_types and "auth_success" in event_types:
            return {
                "incident_type": "Privilege Escalation",
                "severity": "critical",
                "confidence": "high",
            }
        return {
            "incident_type": "Sudo Activity",
            "severity": max_severity(_severity_for_level(latest_level), "medium"),
            "confidence": "medium",
        }

    if family == "recon":
        ports = {alert.get("destination_port") for alert in alerts if alert.get("destination_port") is not None}
        targets = {alert.get("target_host") for alert in alerts if alert.get("target_host")}
        event_types = {str(alert.get("event_type") or "") for alert in alerts}
        if (
            "port_scan" in event_types
            or len(ports) >= THRESHOLDS["recon_ports"]
            or len(targets) >= THRESHOLDS["recon_targets"]
            or len(alerts) >= 20
        ):
            return {
                "incident_type": "Reconnaissance",
                "severity": "high" if len(ports) >= 50 or len(alerts) >= 50 else "medium",
                "confidence": "medium",
            }
        return {
            "incident_type": "Connection Activity",
            "severity": max_severity(_severity_for_level(latest_level), "low"),
            "confidence": "low",
        }

    if family == "file":
        file_path = str(latest.get("file_path") or "")
        critical_file = file_path in CRITICAL_FILES or any(file_path.startswith(prefix) for prefix in SUSPICIOUS_PATH_PREFIXES)
        return {
            "incident_type": "File Tampering",
            "severity": "critical" if critical_file else max_severity(_severity_for_level(latest_level), "high"),
            "confidence": "high" if critical_file or len(alerts) > 1 else "medium",
        }

    if family == "execution":
        process_name = str(latest.get("process_name") or "").lower()
        file_path = str(latest.get("file_path") or "").lower()
        suspicious = any(name in process_name for name in SUSPICIOUS_PROCESS_NAMES) or any(
            file_path.startswith(prefix) for prefix in SUSPICIOUS_PATH_PREFIXES
        )
        if latest_event_type == "malware" or suspicious:
            return {
                "incident_type": "Malware Execution",
                "severity": "critical" if latest_event_type == "malware" else "high",
                "confidence": "medium",
            }
        return {
            "incident_type": "Process Execution",
            "severity": max_severity(_severity_for_level(latest_level), "medium"),
            "confidence": "low",
        }

    return {
        "incident_type": str(latest_event_type or "other").replace("_", " ").title(),
        "severity": _severity_for_level(latest_level),
        "confidence": "low",
    }


def build_entities(alerts: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "source_ips": _list_unique([alert.get("source_ip") for alert in alerts]),
        "target_ips": _list_unique([alert.get("target_ip") for alert in alerts]),
        "target_hosts": _list_unique([alert.get("target_host") for alert in alerts]),
        "users": _list_unique([alert.get("user") for alert in alerts]),
        "destination_ports": _list_unique([alert.get("destination_port") for alert in alerts]),
        "process_names": _list_unique([alert.get("process_name") for alert in alerts]),
        "file_paths": _list_unique([alert.get("file_path") for alert in alerts]),
        "rule_ids": _list_unique([alert.get("rule_id") for alert in alerts]),
    }


def build_timeline(alerts: list[dict[str, Any]], alert_mongo_ids: list[str]) -> list[dict[str, Any]]:
    timeline: list[dict[str, Any]] = []
    for mongo_id, alert in sorted(
        zip(alert_mongo_ids, alerts),
        key=lambda item: parse_timestamp(item[1].get("timestamp")),
    ):
        timeline.append(
            {
                "alert_mongo_id": mongo_id,
                "timestamp": isoformat_utc(alert.get("timestamp")),
                "event_type": alert.get("event_type"),
                "source_ip": alert.get("source_ip"),
                "target_ip": alert.get("target_ip"),
                "target_host": alert.get("target_host"),
                "user": alert.get("user"),
                "destination_port": alert.get("destination_port"),
                "rule_id": alert.get("rule_id"),
                "rule_description": alert.get("rule_description"),
            }
        )
    return timeline


def build_summary(incident_type: str, alerts: list[dict[str, Any]], entities: dict[str, Any]) -> str:
    first_seen = isoformat_utc(min(alert.get("timestamp") for alert in alerts))
    last_seen = isoformat_utc(max(alert.get("timestamp") for alert in alerts))
    source_ip = entities["source_ips"][0] if entities["source_ips"] else "unknown source"
    target_host = entities["target_hosts"][0] if entities["target_hosts"] else "unknown host"
    user = entities["users"][0] if entities["users"] else "unknown user"
    file_path = entities["file_paths"][0] if entities["file_paths"] else "unknown file"

    if incident_type == "Brute Force":
        return f"Repeated authentication failures were observed from {source_ip} against {target_host} between {first_seen} and {last_seen}."
    if incident_type == "Password Spray":
        return f"Authentication failures from {source_ip} targeted multiple usernames on {target_host} between {first_seen} and {last_seen}."
    if incident_type == "Account Compromise":
        return f"Authentication failures followed by a success were observed from {source_ip} on {target_host} between {first_seen} and {last_seen}."
    if incident_type == "Privilege Escalation":
        return f"Successful authentication followed by privileged execution was observed for user {user} on {target_host}."
    if incident_type == "Reconnaissance":
        return f"Network reconnaissance activity from {source_ip} was observed against multiple services or targets between {first_seen} and {last_seen}."
    if incident_type == "File Tampering":
        return f"File integrity activity affecting {file_path} was observed on {target_host} between {first_seen} and {last_seen}."
    if incident_type == "Malware Execution":
        return f"Suspicious process or malware-like execution was observed on {target_host} between {first_seen} and {last_seen}."
    if incident_type == "Authentication Failure":
        return f"Authentication failures from {source_ip} against {target_host} were observed between {first_seen} and {last_seen}."
    if incident_type == "Authentication Success":
        return f"Authentication success activity was observed for {user} on {target_host}."
    return f"{len(alerts)} related alerts were correlated into incident type {incident_type}."


def build_representative_alert(
    incident_id: str,
    incident_type: str,
    severity: str,
    alerts: list[dict[str, Any]],
    entities: dict[str, Any],
) -> dict[str, Any]:
    latest = max(alerts, key=lambda alert: parse_timestamp(alert.get("timestamp")))
    timestamps = [parse_timestamp(alert.get("timestamp")) for alert in alerts]
    ports = [alert.get("destination_port") for alert in alerts if alert.get("destination_port") is not None]
    port_counts = Counter(ports)
    target_ips = [alert.get("target_ip") for alert in alerts if alert.get("target_ip")]
    target_ip_counts = Counter(target_ips)

    return {
        "alert_id": incident_id,
        "alert_type": incident_type,
        "severity": severity,
        "timestamp": isoformat_utc(latest.get("timestamp")),
        "source_ip": entities["source_ips"][0] if entities["source_ips"] else "N/A",
        "destination_ip": entities["target_ips"][0] if entities["target_ips"] else "N/A",
        "description": build_summary(incident_type, alerts, entities),
        "event_count": len(alerts),
        "event_ids": [str(alert.get("rule_id") or "") for alert in alerts if alert.get("rule_id")] or [incident_id],
        "first_seen": min(timestamps).isoformat(),
        "last_seen": max(timestamps).isoformat(),
        "unique_destinations": len(entities["target_ips"]) or len(entities["target_hosts"]),
        "unique_ports": len(entities["destination_ports"]),
        "top_destination_ip": target_ip_counts.most_common(1)[0][0] if target_ip_counts else None,
        "top_ports": [port for port, _ in port_counts.most_common(5)],
        "window_minutes": max(1, int((max(timestamps) - min(timestamps)).total_seconds() // 60) + 1),
    }


def incident_matches_existing(incident: dict[str, Any], scope: dict[str, Any], normalized_alert: dict[str, Any]) -> bool:
    if not incident:
        return False
    if str(incident.get("status") or "").lower() == "resolved":
        return False

    family = str(scope["family"])
    source_ip = str(normalized_alert.get("source_ip") or "")
    target_host = str(normalized_alert.get("target_host") or "")
    user = str(normalized_alert.get("user") or "")
    incident_source_ip = str(incident.get("source_ip") or "")
    incident_target_host = str(incident.get("target_host") or "")
    incident_user = str(incident.get("user") or "")

    if family == "auth":
        return incident_source_ip == source_ip and incident_target_host == target_host
    if family == "user":
        return incident_target_host == target_host and incident_user == user
    if family == "recon":
        return incident_source_ip == source_ip
    if family == "file":
        return incident_target_host == target_host and str(incident.get("file_path") or "") == str(normalized_alert.get("file_path") or "")
    if family == "execution":
        return incident_target_host == target_host and (
            str(incident.get("process_name") or "") == str(normalized_alert.get("process_name") or "")
            or str(incident.get("file_path") or "") == str(normalized_alert.get("file_path") or "")
        )
    return str(incident.get("correlation_key") or "") == str(scope["correlation_key"])


def get_auto_close_cutoff(family: str) -> str:
    return (now_utc() - timedelta(minutes=AUTO_CLOSE_MINUTES.get(family, AUTO_CLOSE_MINUTES["generic"]))).isoformat()


def build_correlated_incident_document(
    alerts: list[dict[str, Any]],
    alert_mongo_ids: list[str],
    scope: dict[str, Any],
    existing_incident: dict[str, Any] | None = None,
) -> dict[str, Any]:
    classification = classify_incident(scope, alerts)
    entities = build_entities(alerts)
    created_at = existing_incident.get("created_at") if existing_incident else now_utc().isoformat()
    incident_id = existing_incident.get("incident_id") if existing_incident else make_incident_id()
    first_seen = min(parse_timestamp(alert.get("timestamp")) for alert in alerts).isoformat()
    last_seen = max(parse_timestamp(alert.get("timestamp")) for alert in alerts).isoformat()
    representative_alert = build_representative_alert(
        incident_id=incident_id,
        incident_type=classification["incident_type"],
        severity=classification["severity"],
        alerts=alerts,
        entities=entities,
    )

    return {
        "incident_id": incident_id,
        "correlation_key": scope["correlation_key"],
        "correlation_family": scope["family"],
        "created_at": created_at,
        "updated_at": now_utc().isoformat(),
        "first_seen": first_seen,
        "last_seen": last_seen,
        "incident_type": classification["incident_type"],
        "severity": classification["severity"],
        "confidence": classification["confidence"],
        "status": existing_incident.get("status", "open") if existing_incident else "open",
        "alert_count": len(alerts),
        "alert_ids": alert_mongo_ids,
        "source_ip": entities["source_ips"][0] if entities["source_ips"] else None,
        "target_ip": entities["target_ips"][0] if entities["target_ips"] else None,
        "target_host": entities["target_hosts"][0] if entities["target_hosts"] else None,
        "user": entities["users"][0] if entities["users"] else None,
        "process_name": entities["process_names"][0] if entities["process_names"] else None,
        "file_path": entities["file_paths"][0] if entities["file_paths"] else None,
        "entities": entities,
        "timeline": build_timeline(alerts, alert_mongo_ids),
        "summary": build_summary(classification["incident_type"], alerts, entities),
        "alert": representative_alert,
    }
