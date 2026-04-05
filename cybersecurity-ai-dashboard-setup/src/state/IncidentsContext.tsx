import React, { createContext, useContext, useEffect, useMemo, useState } from 'react';
import type { Alert, AiModelOutput } from '../data/mockData';

type AlertsContextValue = {
  alerts: Alert[];
  queuedCount: number;
  lastReleaseAt: string | null;
  lastAiAt: string | null;
  error: string | null;
  updateIncidentStatus: (incidentId: string, status: Alert['status']) => Promise<void>;
};

type IncidentApiRecord = {
  mongo_id?: string;
  incident_id?: string;
  incident_type?: string;
  summary?: string;
  last_seen?: string;
  created_at?: string;
  alert_id?: string;
  alert_count?: number;
  alert?: {
    alert_id?: string;
    alert_type?: string;
    severity?: string;
    timestamp?: string;
    source_ip?: string;
    destination_ip?: string;
    description?: string;
  };
  response?: AiModelOutput;
  status?: string;
};

const AlertsContext = createContext<AlertsContextValue | null>(null);
const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';
const POLL_MS = 15000;

function toSeverity(raw: unknown): Alert['severity'] {
  const s = String(raw || '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium') return 'medium';
  if (s === 'low') return 'low';
  return 'medium';
}

function toStatus(raw: unknown): Alert['status'] {
  const status = String(raw || '').toLowerCase();
  if (status === 'resolved') return 'resolved';
  if (status === 'dismissed') return 'dismissed';
  if (status === 'investigating') return 'investigating';
  return 'open';
}

function toRiskScore(severity: Alert['severity']): number {
  if (severity === 'critical') return 95;
  if (severity === 'high') return 80;
  if (severity === 'medium') return 60;
  return 40;
}

function normalizeIncident(record: IncidentApiRecord): Alert {
  const ai = record.response;
  const severity = toSeverity(ai?.severity ?? record.alert?.severity);
  const sourceIP = record.alert?.source_ip || 'N/A';
  const destinationIP = record.alert?.destination_ip || 'N/A';
  const category = ai?.category || record.incident_type || record.alert?.alert_type || 'Security Incident';
  const incidentId =
    record.incident_id || record.alert_id || record.alert?.alert_id || record.mongo_id || `INC-${Date.now()}`;

  return {
    id: incidentId,
    title: category,
    description: record.summary || record.alert?.description || ai?.impact || 'Correlated incident from MongoDB',
    severity,
    status: toStatus(record.status),
    source: 'Incidence DB',
    sourceIP,
    destinationIP,
    timestamp: record.last_seen || record.alert?.timestamp || record.created_at || new Date().toISOString(),
    category,
    mitreTactic: 'N/A',
    mitreId: 'N/A',
    affectedAssets: destinationIP && destinationIP !== 'N/A' ? [destinationIP] : [],
    iocType: 'IP Address',
    iocValue: sourceIP,
    ai_model: ai,
    aiSolution: {
      summary: ai?.summary || 'AI analysis available in incident response collection.',
      riskScore: toRiskScore(severity),
      confidence: ai ? 85 : 0,
      analysis: ai?.impact || '',
      recommendation: ai?.recommended_actions || [],
      automatedActions: [],
      relatedCVEs: [],
      threatIntelligence: '',
    },
    mcpTools: [],
    _raw: record,
  };
}

async function fetchIncidents(): Promise<Alert[]> {
  const response = await fetch(`${API_BASE_URL}/api/incidents`);
  const text = await response.text();

  let payload: unknown = [];
  try {
    payload = JSON.parse(text);
  } catch {
    throw new Error(`Incidents API returned invalid JSON (${response.status})`);
  }

  if (!response.ok) {
    const message = (payload as any)?.detail?.error ?? (payload as any)?.error ?? text;
    throw new Error(`Incidents API error (${response.status}): ${message}`);
  }

  if (!Array.isArray(payload)) return [];
  return payload.map((item) => normalizeIncident(item as IncidentApiRecord));
}

async function patchIncidentStatus(incidentId: string, status: Alert['status']): Promise<Alert> {
  const response = await fetch(`${API_BASE_URL}/api/incidents/${incidentId}/status`, {
    method: 'PATCH',
    headers: {
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({ status }),
  });
  const text = await response.text();

  let payload: unknown = {};
  try {
    payload = text ? JSON.parse(text) : {};
  } catch {
    throw new Error(`Incident status API returned invalid JSON (${response.status})`);
  }

  if (!response.ok) {
    const message = (payload as any)?.detail?.error ?? (payload as any)?.error ?? text;
    throw new Error(`Incident status API error (${response.status}): ${message}`);
  }

  return normalizeIncident(((payload as any)?.incident ?? {}) as IncidentApiRecord);
}

export function AlertsProvider({ children }: { children: React.ReactNode }) {
  const [released, setReleased] = useState<Alert[]>([]);
  const [lastReleaseAt, setLastReleaseAt] = useState<string | null>(null);
  const [lastAiAt, setLastAiAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    const load = async () => {
      try {
        const incidents = await fetchIncidents();
        if (cancelled) return;
        setReleased(
          incidents.sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
        );
        setLastReleaseAt(new Date().toISOString());
        setLastAiAt(new Date().toISOString());
        setError(null);
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : String(e));
      }
    };

    void load();
    const timer = window.setInterval(() => void load(), POLL_MS);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  const updateIncidentStatus = async (incidentId: string, status: Alert['status']) => {
    const updatedIncident = await patchIncidentStatus(incidentId, status);
    setReleased((current) =>
      current
        .map((incident) => (incident.id === incidentId ? updatedIncident : incident))
        .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime())
    );
    setLastReleaseAt(new Date().toISOString());
  };

  const value = useMemo(
    () => ({
      alerts: released,
      queuedCount: 0,
      lastReleaseAt,
      lastAiAt,
      error,
      updateIncidentStatus,
    }),
    [released, lastReleaseAt, lastAiAt, error]
  );

  return <AlertsContext.Provider value={value}>{children}</AlertsContext.Provider>;
}

export function useAlerts() {
  const ctx = useContext(AlertsContext);
  if (!ctx) throw new Error('useAlerts must be used within AlertsProvider');
  return ctx;
}
