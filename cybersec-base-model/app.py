import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

import requests
from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from bson import ObjectId
from pymongo import MongoClient, ReturnDocument
from pymongo.errors import PyMongoError
from pydantic import BaseModel, Field
from correlation_engine import (
    build_correlated_incident_document,
    build_recent_alerts_query,
    get_auto_close_cutoff,
    get_correlation_scope,
    incident_matches_existing,
)
from rag import RetrievedChunk, get_rag_engine
from wazuh_normalizer import normalize_wazuh_alert, safe_get


def load_env_file() -> None:
    env_path = os.path.join(os.path.dirname(__file__), ".env")
    if not os.path.exists(env_path):
        return

    with open(env_path, "r", encoding="utf-8") as env_file:
        for raw_line in env_file:
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue

            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip("'").strip('"')
            os.environ.setdefault(key, value)


load_env_file()


LLAMA_SERVER_URL = os.getenv(
    "LLAMA_SERVER_URL",
    "http://127.0.0.1:8080/v1/chat/completions",
)
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "8000"))
MONGODB_URI = os.getenv("MONGODB_URI", "")
ALERTS_DB_NAME = os.getenv("ALERTS_DB_NAME", "alerts")
ALERTS_COLLECTION = os.getenv("ALERTS_COLLECTION", "alert")
RESPONSES_DB_NAME = os.getenv("RESPONSES_DB_NAME", "incidence_response")
RESPONSES_COLLECTION = os.getenv("RESPONSES_COLLECTION", "incidence")
THREATFOX_AUTH_KEY = os.getenv("THREATFOX_AUTH_KEY", "")

SYSTEM_PROMPT = """You are a cybersecurity incident triage assistant.

Always answer in valid JSON with this exact schema:
{
  "summary": "short plain-English summary",
  "severity": "low|medium|high|critical",
  "category": "attack or alert type",
  "indicators": ["indicator 1", "indicator 2"],
  "impact": "business or technical impact",
  "recommended_actions": ["action 1", "action 2", "action 3"]
}

Rules:
- Return JSON only. Do not add markdown.
- Keep the summary under 60 words.
- If the input is unclear, make the best reasonable inference and state uncertainty in the summary.
- Recommended actions must be concrete and operational.
- Indicators must be concise strings.
- The input will be a JSON alert object from a detection pipeline.
- Base your answer on the alert fields such as alert_type, severity, source_ip, destination_ip, description, event_count, first_seen, last_seen, top_ports, and window_minutes.
- Preserve the likely meaning of the original alert severity, but you may adjust it if the evidence strongly suggests otherwise.
"""


class AlertRequest(BaseModel):
    alert_id: str
    alert_type: str
    severity: str
    timestamp: str
    source_ip: str
    destination_ip: str
    description: str
    event_count: int = Field(..., ge=0)
    event_ids: list[str] = Field(default_factory=list)
    first_seen: str | None = None
    last_seen: str | None = None
    unique_destinations: int | None = Field(default=None, ge=0)
    unique_ports: int | None = Field(default=None, ge=0)
    top_destination_ip: str | None = None
    top_ports: list[int | str] = Field(default_factory=list)
    window_minutes: int | None = Field(default=None, ge=0)


class ChatRequest(BaseModel):
    alert: AlertRequest
    context: str | None = Field(default=None, description="Optional extra context")
    temperature: float = Field(default=0.2, ge=0.0, le=1.5)
    max_tokens: int = Field(default=300, ge=64, le=1024)


class ModelResponse(BaseModel):
    summary: str
    severity: str
    category: str
    indicators: list[str]
    impact: str
    recommended_actions: list[str]


class ChatAPIResponse(BaseModel):
    ok: bool
    model: str
    response: ModelResponse
    raw_text: str
    rag_enabled: bool = False
    rag_backend: str | None = None
    rag_query: str | None = None
    rag_sources: list[dict[str, Any]] = Field(default_factory=list)


class AlertCreateResponse(BaseModel):
    ok: bool
    inserted_id: str
    alert: dict[str, Any]
    total_alerts: int
    processing_status: str


class IncidentStatusUpdateRequest(BaseModel):
    status: str


class ThreatIntelResponse(BaseModel):
    ok: bool
    feeds: list[dict[str, Any]]
    vulnerabilities: list[dict[str, Any]]
    stats: dict[str, Any]


app = FastAPI(title="CyberSec Model API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def build_rag_query(request: ChatRequest) -> str:
    alert = request.alert
    query_parts = [
        f"alert type: {alert.alert_type}",
        f"severity: {alert.severity}",
        f"description: {alert.description}",
        f"source ip: {alert.source_ip}",
        f"destination ip: {alert.destination_ip}",
    ]
    if alert.top_ports:
        query_parts.append(f"ports: {', '.join(str(port) for port in alert.top_ports)}")
    if request.context:
        query_parts.append(f"context: {request.context}")
    return "\n".join(part for part in query_parts if part.strip())


def build_user_prompt(request: ChatRequest, rag_context: str | None = None) -> str:
    alert_json = json.dumps(request.alert.model_dump(), indent=2)
    sections: list[str] = []
    if request.context:
        sections.append(f"Operator Context:\n{request.context}")
    if rag_context:
        sections.append(
            "Retrieved Cybersecurity Knowledge:\n"
            f"{rag_context}\n\n"
            "Use the retrieved knowledge only when it is relevant to the alert. "
            "Prefer alert evidence over generic knowledge if they conflict."
        )
    sections.append(f"Alert JSON:\n{alert_json}")
    return "\n\n".join(sections)


def parse_model_json(raw_text: str) -> dict[str, Any]:
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "Model returned non-JSON output",
                "raw_text": raw_text,
            },
        ) from exc

    required_fields = {
        "summary",
        "severity",
        "category",
        "indicators",
        "impact",
        "recommended_actions",
    }
    missing_fields = sorted(required_fields - parsed.keys())
    if missing_fields:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "Model JSON missing required fields",
                "missing_fields": missing_fields,
                "raw_text": raw_text,
            },
        )

    return parsed


def get_mongo_client() -> MongoClient:
    if not MONGODB_URI:
        raise HTTPException(status_code=500, detail={"error": "MONGODB_URI is not configured"})

    return MongoClient(MONGODB_URI, serverSelectionTimeoutMS=10000)


def serialize_document(document: dict[str, Any]) -> dict[str, Any]:
    serialized = dict(document)
    mongo_id = serialized.pop("_id", None)
    if isinstance(mongo_id, ObjectId):
        serialized["mongo_id"] = str(mongo_id)
    elif mongo_id is not None:
        serialized["mongo_id"] = str(mongo_id)
    return serialized


def ensure_mongo_indexes() -> None:
    client: MongoClient | None = None
    try:
        client = get_mongo_client()
        alerts_collection = client[ALERTS_DB_NAME][ALERTS_COLLECTION]
        incidents_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]

        alerts_collection.create_index([("timestamp", -1)])
        alerts_collection.create_index([("source_ip", 1), ("target_host", 1), ("event_type", 1), ("timestamp", -1)])
        alerts_collection.create_index([("target_host", 1), ("user", 1), ("event_type", 1), ("timestamp", -1)])
        alerts_collection.create_index([("rule_id", 1), ("timestamp", -1)])
        alerts_collection.create_index([("processing_status", 1), ("received_at", -1)])

        incidents_collection.create_index(
            [("incident_id", 1)],
            unique=True,
            partialFilterExpression={"incident_id": {"$type": "string"}},
        )
        incidents_collection.create_index([("correlation_key", 1), ("status", 1)])
        incidents_collection.create_index([("status", 1), ("last_seen", -1)])
        incidents_collection.create_index([("source_ip", 1), ("target_host", 1), ("incident_type", 1), ("status", 1)])
        incidents_collection.create_index([("target_host", 1), ("user", 1), ("incident_type", 1), ("status", 1)])
    finally:
        if client is not None:
            client.close()


def auto_close_stale_incidents(client: MongoClient) -> None:
    incidents_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]
    for family in ("auth", "user", "recon", "file", "execution", "generic"):
        incidents_collection.update_many(
            {
                "correlation_family": family,
                "status": {"$in": ["open", "investigating"]},
                "last_seen": {"$lt": get_auto_close_cutoff(family)},
            },
            {
                "$set": {
                    "status": "resolved",
                    "resolved_at": datetime.now(timezone.utc).isoformat(),
                }
            },
        )


def find_existing_incident(
    client: MongoClient,
    scope: dict[str, Any],
    normalized_alert: dict[str, Any],
) -> dict[str, Any] | None:
    incidents_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]

    candidates = incidents_collection.find(
        {
            "status": {"$in": ["open", "investigating"]},
            "$or": [
                {"correlation_key": scope["correlation_key"]},
                {
                    "source_ip": normalized_alert.get("source_ip"),
                    "target_host": normalized_alert.get("target_host"),
                },
                {
                    "target_host": normalized_alert.get("target_host"),
                    "user": normalized_alert.get("user"),
                },
            ],
        }
    ).sort("updated_at", -1)

    for candidate in candidates:
        serialized_candidate = serialize_document(candidate)
        if incident_matches_existing(serialized_candidate, scope, normalized_alert):
            return candidate
    return None


def severity_label(level: int) -> str:
    if level >= 12:
        return "critical"
    if level >= 8:
        return "high"
    if level >= 5:
        return "medium"
    return "low"


def build_chat_request_from_normalized_alert(normalized_alert: dict[str, Any]) -> ChatRequest:
    destination_port = normalized_alert.get("destination_port")
    alert_id = str(
        normalized_alert.get("rule_id")
        or safe_get(normalized_alert, "original_alert", "id")
        or f"INC-{int(datetime.now(timezone.utc).timestamp())}"
    )
    alert_type = str(normalized_alert.get("event_type") or normalized_alert.get("rule_description") or "other")
    severity = severity_label(int(normalized_alert.get("severity") or 0))
    timestamp = str(normalized_alert.get("timestamp") or datetime.now(timezone.utc).isoformat())
    source_ip = str(normalized_alert.get("source_ip") or "N/A")
    destination_ip = str(normalized_alert.get("target_ip") or "N/A")
    description = str(normalized_alert.get("rule_description") or normalized_alert.get("raw_log") or "")
    raw_alert = normalized_alert.get("original_alert") if isinstance(normalized_alert.get("original_alert"), dict) else {}
    event_ids = raw_alert.get("event_ids") if isinstance(raw_alert.get("event_ids"), list) else [alert_id]
    top_ports = [destination_port] if destination_port is not None else []

    return ChatRequest(
        alert=AlertRequest(
            alert_id=alert_id,
            alert_type=alert_type,
            severity=severity,
            timestamp=timestamp,
            source_ip=source_ip,
            destination_ip=destination_ip,
            description=description,
            event_count=1,
            event_ids=[str(event_id) for event_id in event_ids],
            first_seen=timestamp,
            last_seen=timestamp,
            unique_destinations=1 if destination_ip != "N/A" else 0,
            unique_ports=1 if destination_port is not None else 0,
            top_destination_ip=destination_ip if destination_ip != "N/A" else None,
            top_ports=top_ports,
            window_minutes=1,
        ),
        context=(
            "This incident was normalized from a raw Wazuh alert. "
            f"Target host: {normalized_alert.get('target_host') or 'unknown'}. "
            f"User: {normalized_alert.get('user') or 'unknown'}. "
            f"Process: {normalized_alert.get('process_name') or 'unknown'}. "
            f"File path: {normalized_alert.get('file_path') or 'unknown'}."
        ),
        temperature=0.2,
        max_tokens=300,
    )


def run_model(request: ChatRequest) -> ChatAPIResponse:
    rag_query = build_rag_query(request)
    rag_sources: list[RetrievedChunk] = []
    rag_context = ""
    rag_enabled = False

    rag_engine = get_rag_engine()
    if rag_engine.enabled:
        try:
            rag_sources = rag_engine.retrieve(rag_query)
            rag_context = rag_engine.format_context(rag_sources)
            rag_enabled = rag_engine.status == "ready"
        except Exception as exc:
            print(f"[RAG] Retrieval skipped: {exc}")

    payload = {
        "model": "local-cybersec-model",
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": build_user_prompt(request, rag_context=rag_context)},
        ],
        "temperature": request.temperature,
        "max_tokens": request.max_tokens,
        "stream": False,
    }

    try:
        upstream_response = requests.post(LLAMA_SERVER_URL, json=payload, timeout=120)
        upstream_response.raise_for_status()
    except requests.HTTPError as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "llama-server returned an error",
                "status_code": exc.response.status_code,
                "body": exc.response.text,
            },
        ) from exc
    except requests.RequestException as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "Could not reach llama-server",
                "message": str(exc),
            },
        ) from exc

    data = upstream_response.json()
    try:
        raw_text = data["choices"][0]["message"]["content"].strip()
    except (KeyError, IndexError, TypeError) as exc:
        raise HTTPException(
            status_code=502,
            detail={
                "error": "Unexpected llama-server response format",
                "body": data,
            },
        ) from exc

    parsed = parse_model_json(raw_text)
    normalized = ModelResponse(**parsed)

    api_response = ChatAPIResponse(
        ok=True,
        model=data.get("model", "local-cybersec-model"),
        response=normalized,
        raw_text=raw_text,
        rag_enabled=rag_enabled,
        rag_backend=rag_engine.backend if rag_enabled else None,
        rag_query=rag_query if rag_enabled else None,
        rag_sources=[item.to_api_dict() for item in rag_sources],
    )
    return api_response


def map_nvd_severity(vulnerability: dict[str, Any]) -> str:
    metrics = vulnerability.get("cve", {}).get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key)
        if isinstance(values, list) and values:
            cvss_data = values[0].get("cvssData", {})
            severity = cvss_data.get("baseSeverity")
            if severity:
                return str(severity).lower()
    return "medium"


def fetch_nvd_cves(params: dict[str, Any]) -> list[dict[str, Any]]:
    response = requests.get(
        "https://services.nvd.nist.gov/rest/json/cves/2.0",
        params=params,
        timeout=30,
    )
    response.raise_for_status()
    payload = response.json()
    vulnerabilities = payload.get("vulnerabilities", [])
    return vulnerabilities if isinstance(vulnerabilities, list) else []


def sort_vulnerabilities_by_date(vulnerabilities: list[dict[str, Any]], field: str) -> list[dict[str, Any]]:
    def extract_date(item: dict[str, Any]) -> float:
        cve = item.get("cve", {})
        raw_value = cve.get(field) or cve.get("published")
        try:
            normalized = str(raw_value).replace("Z", "+00:00")
            return datetime.fromisoformat(normalized).timestamp()
        except Exception:
            return 0.0

    return sorted(vulnerabilities, key=extract_date, reverse=True)


def build_threat_feed_item(vulnerability: dict[str, Any]) -> dict[str, Any]:
    cve = vulnerability.get("cve", {})
    cve_id = str(cve.get("id") or "NVD-UNKNOWN")
    descriptions = cve.get("descriptions", [])
    description = next(
        (
            item.get("value")
            for item in descriptions
            if isinstance(item, dict) and item.get("lang") == "en" and item.get("value")
        ),
        "No description available.",
    )
    references = cve.get("references", [])
    source_url = next(
        (
            item.get("url")
            for item in references
            if isinstance(item, dict) and item.get("url")
        ),
        f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    )
    category = "Known Exploited Vulnerability"

    return {
        "id": cve_id,
        "title": cve_id,
        "severity": map_nvd_severity(vulnerability),
        "source": "NVD / CISA KEV",
        "timestamp": cve.get("published") or datetime.now(timezone.utc).isoformat(),
        "category": category,
        "description": description,
        "iocs": [cve_id],
        "url": source_url,
    }


def build_vulnerability_item(vulnerability: dict[str, Any]) -> dict[str, Any]:
    cve = vulnerability.get("cve", {})
    cve_id = str(cve.get("id") or "NVD-UNKNOWN")
    metrics = cve.get("metrics", {})
    score = 0.0

    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        values = metrics.get(key)
        if isinstance(values, list) and values:
            cvss_data = values[0].get("cvssData", {})
            base_score = cvss_data.get("baseScore")
            if base_score is not None:
                score = float(base_score)
                break

    configurations = cve.get("configurations", [])
    product = "Unknown Product"
    if isinstance(configurations, list):
        for configuration in configurations:
            nodes = configuration.get("nodes", [])
            if not isinstance(nodes, list):
                continue
            for node in nodes:
                cpe_match = node.get("cpeMatch", [])
                if isinstance(cpe_match, list) and cpe_match:
                    criteria = cpe_match[0].get("criteria")
                    if criteria:
                        product = str(criteria)
                        break
            if product != "Unknown Product":
                break

    return {
        "id": cve_id,
        "score": score,
        "status": "Known Exploited" if cve.get("cisaExploitAdd") else "Published",
        "product": product,
        "published": cve.get("published"),
        "severity": map_nvd_severity(vulnerability),
        "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
    }


def fetch_threatfox_iocs(days: int = 1, limit: int = 10) -> list[dict[str, Any]]:
    if not THREATFOX_AUTH_KEY:
        return []

    response = requests.post(
        "https://threatfox-api.abuse.ch/api/v1/",
        headers={"Auth-Key": THREATFOX_AUTH_KEY},
        json={"query": "get_iocs", "days": days},
        timeout=30,
    )
    response.raise_for_status()
    payload = response.json()
    data = payload.get("data", [])
    if not isinstance(data, list):
        return []
    return data[:limit]


def build_threatfox_feed_item(item: dict[str, Any]) -> dict[str, Any]:
    malware_name = item.get("malware_printable") or item.get("malware") or "Unknown Malware"
    description_parts = [
        str(item.get("threat_type_desc") or item.get("threat_type") or "Threat IOC"),
        f"IOC: {item.get('ioc')}" if item.get("ioc") else "",
        f"Malware: {malware_name}" if malware_name else "",
        f"Confidence: {item.get('confidence_level')}" if item.get("confidence_level") is not None else "",
    ]
    return {
        "id": f"TFX-{item.get('id')}",
        "title": malware_name,
        "severity": "high" if str(item.get("confidence_level") or "50").isdigit() and int(item.get("confidence_level") or 50) >= 75 else "medium",
        "source": "ThreatFox",
        "timestamp": item.get("first_seen") or item.get("last_seen") or datetime.now(timezone.utc).isoformat(),
        "category": item.get("threat_type_desc") or item.get("threat_type") or "IOC",
        "description": ". ".join(part for part in description_parts if part),
        "iocs": [str(item.get("ioc"))] if item.get("ioc") else [],
    }


def fetch_threat_intel_payload() -> ThreatIntelResponse:
    now = datetime.now(timezone.utc)
    kev_start = (now - timedelta(days=120)).isoformat().replace("+00:00", "Z")
    kev_end = now.isoformat().replace("+00:00", "Z")
    pub_start = (now - timedelta(days=30)).isoformat().replace("+00:00", "Z")
    pub_end = now.isoformat().replace("+00:00", "Z")
    try:
        threatfox_iocs = fetch_threatfox_iocs(days=1, limit=8)
        latest_kev = sort_vulnerabilities_by_date(
            fetch_nvd_cves(
                {
                    "hasKev": "",
                    "kevStartDate": kev_start,
                    "kevEndDate": kev_end,
                    "resultsPerPage": 12,
                    "startIndex": 0,
                }
            ),
            "cisaExploitAdd",
        )[:6]
        latest_critical = sort_vulnerabilities_by_date(
            fetch_nvd_cves(
                {
                    "cvssV3Severity": "CRITICAL",
                    "pubStartDate": pub_start,
                    "pubEndDate": pub_end,
                    "resultsPerPage": 10,
                    "startIndex": 0,
                }
            ),
            "published",
        )[:5]
    except requests.RequestException as exc:
        raise HTTPException(
            status_code=502,
            detail={"error": "Failed to fetch live threat intel", "message": str(exc)},
        ) from exc

    kev_feeds = [build_threat_feed_item(item) for item in latest_kev]
    threatfox_feeds = [build_threatfox_feed_item(item) for item in threatfox_iocs]
    feeds = threatfox_feeds + kev_feeds
    vulnerabilities = [build_vulnerability_item(item) for item in latest_critical]

    return ThreatIntelResponse(
        ok=True,
        feeds=feeds,
        vulnerabilities=vulnerabilities,
        stats={
            "activeThreats": len(threatfox_feeds) if threatfox_feeds else len(feeds),
            "criticalCves": len(vulnerabilities),
            "aptGroupsTracked": 6,
            "iocCount": sum(len(feed["iocs"]) for feed in feeds),
            "threatfoxEnabled": bool(THREATFOX_AUTH_KEY),
        },
    )


def build_chat_request_from_incident(incident: dict[str, Any]) -> ChatRequest:
    representative_alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
    entities = incident.get("entities") if isinstance(incident.get("entities"), dict) else {}
    source_ip = representative_alert.get("source_ip") or "N/A"
    destination_ip = representative_alert.get("destination_ip") or "N/A"
    description = incident.get("summary") or representative_alert.get("description") or "Correlated security incident"
    event_ids = incident.get("alert_ids") if isinstance(incident.get("alert_ids"), list) else []
    target_hosts = entities.get("target_hosts") if isinstance(entities.get("target_hosts"), list) else []
    users = entities.get("users") if isinstance(entities.get("users"), list) else []
    process_names = entities.get("process_names") if isinstance(entities.get("process_names"), list) else []
    file_paths = entities.get("file_paths") if isinstance(entities.get("file_paths"), list) else []

    return ChatRequest(
        alert=AlertRequest(
            alert_id=str(incident.get("incident_id") or representative_alert.get("alert_id") or "INCIDENT"),
            alert_type=str(incident.get("incident_type") or representative_alert.get("alert_type") or "Security Incident"),
            severity=str(incident.get("severity") or representative_alert.get("severity") or "medium"),
            timestamp=str(incident.get("last_seen") or representative_alert.get("timestamp") or datetime.now(timezone.utc).isoformat()),
            source_ip=str(source_ip),
            destination_ip=str(destination_ip),
            description=str(description),
            event_count=int(incident.get("alert_count") or representative_alert.get("event_count") or 1),
            event_ids=[str(event_id) for event_id in event_ids],
            first_seen=str(incident.get("first_seen") or representative_alert.get("first_seen")),
            last_seen=str(incident.get("last_seen") or representative_alert.get("last_seen")),
            unique_destinations=int(representative_alert.get("unique_destinations") or 0),
            unique_ports=int(representative_alert.get("unique_ports") or 0),
            top_destination_ip=representative_alert.get("top_destination_ip"),
            top_ports=[int(port) for port in representative_alert.get("top_ports", []) if str(port).strip()],
            window_minutes=int(representative_alert.get("window_minutes") or 1),
        ),
        context=(
            "This request summarizes a correlated incident built from normalized Wazuh alerts. "
            f"Target hosts: {', '.join(target_hosts) if target_hosts else 'unknown'}. "
            f"Users: {', '.join(users) if users else 'unknown'}. "
            f"Processes: {', '.join(process_names) if process_names else 'unknown'}. "
            f"Files: {', '.join(file_paths) if file_paths else 'unknown'}."
        ),
        temperature=0.2,
        max_tokens=300,
    )


def upsert_correlated_incident(
    client: MongoClient,
    normalized_alert: dict[str, Any],
    alert_inserted_id: str,
) -> tuple[dict[str, Any], ChatAPIResponse]:
    alerts_collection = client[ALERTS_DB_NAME][ALERTS_COLLECTION]
    incidents_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]
    auto_close_stale_incidents(client)

    scope = get_correlation_scope(normalized_alert)
    recent_alerts_query = build_recent_alerts_query(scope, str(normalized_alert.get("timestamp")))
    recent_alert_documents = list(alerts_collection.find(recent_alerts_query).sort("timestamp", 1))

    if not recent_alert_documents:
        recent_alert_documents = [dict(normalized_alert, _id=ObjectId(alert_inserted_id))]

    existing_incident = find_existing_incident(client, scope, normalized_alert)

    correlated_incident = build_correlated_incident_document(
        alerts=[serialize_document(document) for document in recent_alert_documents],
        alert_mongo_ids=[str(document.get("_id")) for document in recent_alert_documents],
        scope=scope,
        existing_incident=serialize_document(existing_incident) if existing_incident else None,
    )
    incident_response = run_model(build_chat_request_from_incident(correlated_incident))

    correlated_incident["response"] = incident_response.response.model_dump()
    correlated_incident["model"] = incident_response.model
    correlated_incident["raw_text"] = incident_response.raw_text
    correlated_incident["context"] = build_chat_request_from_incident(correlated_incident).context

    if existing_incident:
        incidents_collection.update_one(
            {"_id": existing_incident["_id"]},
            {"$set": correlated_incident},
        )
        correlated_incident["_id"] = existing_incident["_id"]
    else:
        insert_result = incidents_collection.insert_one(correlated_incident)
        correlated_incident["_id"] = insert_result.inserted_id

    return serialize_document(correlated_incident), incident_response


def process_alert_ingestion(normalized_alert: dict[str, Any], alert_inserted_id: str) -> None:
    client: MongoClient | None = None
    try:
        client = get_mongo_client()
        incident, incident_response = upsert_correlated_incident(
            client=client,
            normalized_alert=normalized_alert,
            alert_inserted_id=alert_inserted_id,
        )
        client[ALERTS_DB_NAME][ALERTS_COLLECTION].update_one(
            {"_id": ObjectId(alert_inserted_id)},
            {
                "$set": {
                    "processing_status": "completed",
                    "incident_id": incident.get("incident_id"),
                    "incident_mongo_id": incident.get("mongo_id"),
                    "last_processed_at": datetime.now(timezone.utc).isoformat(),
                    "incident_summary": incident_response.response.summary,
                }
            },
        )
    except Exception as exc:
        try:
            if client is None:
                client = get_mongo_client()
            client[ALERTS_DB_NAME][ALERTS_COLLECTION].update_one(
                {"_id": ObjectId(alert_inserted_id)},
                {
                    "$set": {
                        "processing_status": "failed",
                        "processing_error": str(exc),
                        "last_processed_at": datetime.now(timezone.utc).isoformat(),
                    }
                },
            )
        except Exception:
            pass
    finally:
        if client is not None:
            client.close()


@app.get("/health")
async def health() -> dict[str, str]:
    rag_engine = get_rag_engine()
    return {
        "status": "ok",
        "upstream": LLAMA_SERVER_URL,
        "rag_status": rag_engine.status,
        "rag_backend": rag_engine.backend,
    }


@app.on_event("startup")
async def startup_event() -> None:
    ensure_mongo_indexes()
    get_rag_engine().warmup()


@app.get("/health/db")
async def health_db() -> dict[str, str]:
    client: MongoClient | None = None
    try:
        client = get_mongo_client()
        client.admin.command("ping")
        alerts_collection = client[ALERTS_DB_NAME][ALERTS_COLLECTION]
        responses_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]

        # Touch collection metadata without inserting anything.
        alerts_collection.estimated_document_count()
        responses_collection.estimated_document_count()

        return {
            "status": "ok",
            "alerts_db": ALERTS_DB_NAME,
            "alerts_collection": ALERTS_COLLECTION,
            "responses_db": RESPONSES_DB_NAME,
            "responses_collection": RESPONSES_COLLECTION,
        }
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "MongoDB connection failed", "message": str(exc)},
        ) from exc
    finally:
        if client is not None:
            client.close()


@app.get("/api/alerts", response_model=list[dict[str, Any]])
async def get_alerts() -> list[dict[str, Any]]:
    client: MongoClient | None = None
    try:
        client = get_mongo_client()
        documents = client[ALERTS_DB_NAME][ALERTS_COLLECTION].find().sort("timestamp", -1)
        return [serialize_document(document) for document in documents]
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "Failed to fetch alerts from MongoDB", "message": str(exc)},
        ) from exc
    finally:
        if client is not None:
            client.close()


@app.get("/api/incidents", response_model=list[dict[str, Any]])
async def get_incidents() -> list[dict[str, Any]]:
    client: MongoClient | None = None
    try:
        client = get_mongo_client()
        auto_close_stale_incidents(client)
        documents = (
            client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]
            .find({"incident_id": {"$exists": True}})
            .sort("updated_at", -1)
        )
        return [serialize_document(document) for document in documents]
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "Failed to fetch incidents from MongoDB", "message": str(exc)},
        ) from exc
    finally:
        if client is not None:
            client.close()


@app.get("/api/threat-intel", response_model=ThreatIntelResponse)
async def get_threat_intel() -> ThreatIntelResponse:
    return fetch_threat_intel_payload()


@app.patch("/api/incidents/{incident_id}/status", response_model=dict[str, Any])
async def update_incident_status(incident_id: str, request: IncidentStatusUpdateRequest) -> dict[str, Any]:
    client: MongoClient | None = None
    try:
        new_status = request.status.strip().lower()
        if new_status not in {"open", "investigating", "resolved", "dismissed"}:
            raise HTTPException(status_code=400, detail={"error": "Invalid incident status"})

        client = get_mongo_client()
        incidents_collection = client[RESPONSES_DB_NAME][RESPONSES_COLLECTION]
        update_payload: dict[str, Any] = {
            "status": new_status,
            "updated_at": datetime.now(timezone.utc).isoformat(),
        }
        if new_status == "resolved":
            update_payload["resolved_at"] = datetime.now(timezone.utc).isoformat()
        else:
            update_payload["resolved_at"] = None

        result = incidents_collection.find_one_and_update(
            {"incident_id": incident_id},
            {"$set": update_payload},
            return_document=ReturnDocument.AFTER,
        )

        if result is None:
            raise HTTPException(status_code=404, detail={"error": "Incident not found"})

        return {"ok": True, "incident": serialize_document(result)}
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "Failed to update incident status", "message": str(exc)},
        ) from exc
    finally:
        if client is not None:
            client.close()


@app.post("/api/alerts", response_model=AlertCreateResponse, status_code=202)
async def create_alert(alert: dict[str, Any], background_tasks: BackgroundTasks) -> AlertCreateResponse:
    client: MongoClient | None = None
    try:
        normalized_alert = normalize_wazuh_alert(alert)
        client = get_mongo_client()
        collection = client[ALERTS_DB_NAME][ALERTS_COLLECTION]
        alert_record = dict(normalized_alert)
        alert_record["processing_status"] = "queued"
        alert_record["received_at"] = datetime.now(timezone.utc).isoformat()
        insert_result = collection.insert_one(alert_record)
        total_alerts = collection.estimated_document_count()
        stored_alert = dict(alert_record, _id=insert_result.inserted_id)
        response_alert = serialize_document(stored_alert)
        background_tasks.add_task(
            process_alert_ingestion,
            normalized_alert,
            str(insert_result.inserted_id),
        )

        return AlertCreateResponse(
            ok=True,
            inserted_id=str(insert_result.inserted_id),
            alert=response_alert,
            total_alerts=total_alerts,
            processing_status="queued",
        )
    except PyMongoError as exc:
        raise HTTPException(
            status_code=503,
            detail={"error": "Failed to store alert in MongoDB", "message": str(exc)},
        ) from exc
    finally:
        if client is not None:
            client.close()


@app.post("/api/chat", response_model=ChatAPIResponse)
async def chat(request: ChatRequest) -> ChatAPIResponse:
    return run_model(request)


@app.post("/api/analyze-alert", response_model=ChatAPIResponse)
async def analyze_alert(
    alert: AlertRequest,
    context: str | None = None,
    temperature: float = 0.2,
    max_tokens: int = 300,
) -> ChatAPIResponse:
    request = ChatRequest(
        alert=alert,
        context=context,
        temperature=temperature,
        max_tokens=max_tokens,
    )
    return run_model(request)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("app:app", host=API_HOST, port=API_PORT, reload=False)
