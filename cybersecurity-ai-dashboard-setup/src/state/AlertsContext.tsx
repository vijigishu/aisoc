import React, { createContext, useContext, useEffect, useMemo, useRef, useState } from 'react';
import type { Alert, AiModelOutput } from '../data/mockData';
import configAlerts from '../config/alerts.config.json';
import { analyzeAlertWithLlama } from '../utils/llamaClient';
import { mockAlerts } from '../data/mockData';

type AlertsContextValue = {
  alerts: Alert[]; // released to UI
  queuedCount: number;
  lastReleaseAt: string | null;
  lastAiAt: string | null;
  error: string | null;
};

const AlertsContext = createContext<AlertsContextValue | null>(null);

const RELEASE_MS = 4 * 60 * 1000;

function toSeverity(raw: unknown): Alert['severity'] {
  const s = String(raw || '').toLowerCase();
  if (s === 'critical') return 'critical';
  if (s === 'high') return 'high';
  if (s === 'medium') return 'medium';
  if (s === 'low') return 'low';
  return 'medium';
}

function normalizeConfigAlert(raw: any): Alert {
  const id = raw.alert_id || raw.id || `ALT-${Math.random().toString(16).slice(2, 8)}`;
  const title = raw.alert_type || raw.title || 'Security Alert';
  const severity = toSeverity(raw.severity);
  const timestamp = raw.timestamp || new Date().toISOString();
  const sourceIP = raw.source_ip || raw.sourceIP || 'N/A';
  const destinationIP = raw.destination_ip || raw.destinationIP || raw.top_destination_ip || 'N/A';

  return {
    id,
    title,
    description: raw.description || '',
    severity,
    status: 'open',
    source: 'Alerts Config',
    sourceIP,
    destinationIP,
    timestamp,
    category: title,
    mitreTactic: 'N/A',
    mitreId: 'N/A',
    affectedAssets: destinationIP && destinationIP !== 'N/A' ? [destinationIP] : [],
    iocType: 'IP Address',
    iocValue: sourceIP,
    aiSolution: {
      summary: 'Waiting for AI response…',
      riskScore: severity === 'critical' ? 90 : severity === 'high' ? 75 : severity === 'medium' ? 55 : 35,
      confidence: 0,
      analysis: '',
      recommendation: [],
      automatedActions: [],
      relatedCVEs: [],
      threatIntelligence: '',
    },
    mcpTools: [],
    _raw: raw,
  };
}

export function AlertsProvider({ children }: { children: React.ReactNode }) {
  const historical = useMemo<Alert[]>(
    () => (Array.isArray(mockAlerts) ? mockAlerts.map((a) => ({ ...a, _raw: a })) : []),
    []
  );
  const all = useMemo(() => (Array.isArray(configAlerts) ? configAlerts.map(normalizeConfigAlert) : []), []);
  const [released, setReleased] = useState<Alert[]>([]);
  const [queue, setQueue] = useState<Alert[]>([]);
  const [lastReleaseAt, setLastReleaseAt] = useState<string | null>(null);
  const [lastAiAt, setLastAiAt] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const aiInflight = useRef<string | null>(null);
  const analyzedIds = useRef(new Set<string>());

  const applyAi = (alertId: string, ai: AiModelOutput) => {
    setReleased((prev) =>
      prev.map((a) =>
        a.id === alertId
          ? {
              ...a,
              ai_model: ai,
              // keep existing UI panels working
              title: ai.category || a.title,
              category: ai.category || a.category,
              severity: ai.severity,
              aiSolution: {
                ...a.aiSolution,
                summary: ai.summary,
                analysis: ai.impact,
                recommendation: ai.recommended_actions,
                confidence: 85,
              },
            }
          : a
      )
    );
  };

  useEffect(() => {
    if (aiInflight.current) return;

    const nextAlert = released.find(
      (alert) =>
        alert.source === 'Alerts Config' &&
        !alert.ai_model &&
        !analyzedIds.current.has(alert.id)
    );

    if (!nextAlert) return;

    aiInflight.current = nextAlert.id;
    analyzedIds.current.add(nextAlert.id);

    void (async () => {
      try {
        const ai = await analyzeAlertWithLlama(nextAlert._raw ?? nextAlert);
        applyAi(nextAlert.id, ai);
        setLastAiAt(new Date().toISOString());
        setError(null);
      } catch (e) {
        analyzedIds.current.delete(nextAlert.id);
        setError(e instanceof Error ? e.message : String(e));
      } finally {
        aiInflight.current = null;
      }
    })();
  }, [released]);

  useEffect(() => {
    // release one alert immediately on start
    const [first, ...rest] = all;
    if (first) {
      setReleased([...historical, first]);
      setQueue(rest);
      setLastReleaseAt(new Date().toISOString());
    } else {
      setReleased([...historical]);
      setQueue([]);
    }

    const t = setInterval(() => {
      setQueue((q) => {
        if (q.length === 0) return q;
        setReleased((r) => [...r, ...q]);
        setLastReleaseAt(new Date().toISOString());
        return [];
      });
    }, RELEASE_MS);

    return () => clearInterval(t);
  }, [all]);

  const value = useMemo(
    () => ({
      alerts: released,
      queuedCount: queue.length,
      lastReleaseAt,
      lastAiAt,
      error,
    }),
    [released, queue.length, lastReleaseAt, lastAiAt, error]
  );

  return <AlertsContext.Provider value={value}>{children}</AlertsContext.Provider>;
}

export function useAlerts() {
  const ctx = useContext(AlertsContext);
  if (!ctx) throw new Error('useAlerts must be used within AlertsProvider');
  return ctx;
}
