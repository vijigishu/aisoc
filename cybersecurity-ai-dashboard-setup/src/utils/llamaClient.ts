import type { AiModelOutput } from '../data/mockData';

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

function isValidSeverity(s: unknown): s is AiModelOutput['severity'] {
  return s === 'low' || s === 'medium' || s === 'high' || s === 'critical';
}

export function coerceAiModelOutput(raw: unknown): AiModelOutput | null {
  if (!raw || typeof raw !== 'object') return null;
  const obj = raw as Record<string, unknown>;

  if (typeof obj.summary !== 'string') return null;
  if (!isValidSeverity(obj.severity)) return null;
  if (typeof obj.category !== 'string') return null;
  if (!Array.isArray(obj.indicators) || !obj.indicators.every((x) => typeof x === 'string')) return null;
  if (typeof obj.impact !== 'string') return null;
  if (!Array.isArray(obj.recommended_actions) || !obj.recommended_actions.every((x) => typeof x === 'string')) return null;

  return {
    summary: obj.summary,
    severity: obj.severity,
    category: obj.category,
    indicators: obj.indicators,
    impact: obj.impact,
    recommended_actions: obj.recommended_actions,
  };
}

type AlertApiRequest = {
  alert_id: string;
  alert_type: string;
  severity: string;
  timestamp: string;
  source_ip: string;
  destination_ip: string;
  description: string;
  event_count: number;
  event_ids: string[];
  first_seen: string | null;
  last_seen: string | null;
  unique_destinations: number | null;
  unique_ports: number | null;
  top_destination_ip: string | null;
  top_ports: Array<number | string>;
  window_minutes: number | null;
};

function toOptionalNumber(value: unknown): number | null {
  if (typeof value === 'number' && Number.isFinite(value)) return value;
  if (typeof value === 'string' && value.trim() !== '' && Number.isFinite(Number(value))) {
    return Number(value);
  }
  return null;
}

function normalizeAlertRequest(alertJson: unknown): AlertApiRequest {
  const alert = (alertJson && typeof alertJson === 'object' ? alertJson : {}) as Record<string, unknown>;
  const alertId = String(alert.alert_id ?? alert.id ?? `ALT-${Date.now()}`);
  const alertType = String(alert.alert_type ?? alert.title ?? alert.category ?? 'Security Alert');
  const severity = String(alert.severity ?? 'medium').toLowerCase();
  const timestamp = String(alert.timestamp ?? new Date().toISOString());
  const sourceIp = String(alert.source_ip ?? alert.sourceIP ?? alert.iocValue ?? 'N/A');
  const destinationIp = String(
    alert.destination_ip ?? alert.destinationIP ?? alert.top_destination_ip ?? 'N/A'
  );
  const eventCount = toOptionalNumber(alert.event_count) ?? 1;

  return {
    alert_id: alertId,
    alert_type: alertType,
    severity,
    timestamp,
    source_ip: sourceIp,
    destination_ip: destinationIp,
    description: String(alert.description ?? ''),
    event_count: Math.max(0, eventCount),
    event_ids: Array.isArray(alert.event_ids)
      ? alert.event_ids.map((value) => String(value))
      : [alertId],
    first_seen: alert.first_seen ? String(alert.first_seen) : null,
    last_seen: alert.last_seen ? String(alert.last_seen) : null,
    unique_destinations: toOptionalNumber(alert.unique_destinations),
    unique_ports: toOptionalNumber(alert.unique_ports),
    top_destination_ip: alert.top_destination_ip ? String(alert.top_destination_ip) : null,
    top_ports: Array.isArray(alert.top_ports)
      ? alert.top_ports.filter(
          (value): value is number | string => typeof value === 'number' || typeof value === 'string'
        )
      : [],
    window_minutes: toOptionalNumber(alert.window_minutes),
  };
}

export async function analyzeAlertWithLlama(alertJson: unknown): Promise<AiModelOutput> {
  const res = await fetch(`${API_BASE_URL}/api/chat`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      alert: normalizeAlertRequest(alertJson),
      context: 'Provide concise cybersecurity triage output for the dashboard.',
      temperature: 0.2,
      max_tokens: 300,
    }),
  });

  const text = await res.text();
  let payload: unknown;

  try {
    payload = JSON.parse(text);
  } catch (error) {
    throw new Error(`API returned invalid JSON (${res.status}): ${text || String(error)}`);
  }

  if (!res.ok) {
    const message =
      (payload as any)?.detail?.error ??
      (payload as any)?.detail?.message ??
      (payload as any)?.error ??
      text;
    throw new Error(`Model API error (${res.status}): ${message}`);
  }

  const coerced = coerceAiModelOutput((payload as any)?.response ?? payload);
  if (!coerced) throw new Error('Model API returned an unexpected response schema');
  return coerced;
}
