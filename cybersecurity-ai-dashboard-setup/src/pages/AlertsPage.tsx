import { useState } from 'react';
import {
  AlertTriangle,
  Search,
  Filter,
  ChevronRight,
  Terminal,
  Clock,
  Server,
  Wifi,
  Tag,
} from 'lucide-react';
import type { Alert, Severity, AlertStatus } from '../data/mockData';
import { cn } from '../utils/cn';
import { useAlerts } from '../state/IncidentsContext';

interface AlertsPageProps {
  onAlertSelect: (alert: Alert) => void;
  onOpenMCP: (alert: Alert) => void;
}

const severityConfig: Record<Severity, { color: string; bg: string; border: string; dot: string }> = {
  critical: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/20', dot: 'bg-red-400' },
  high: { color: 'text-orange-400', bg: 'bg-orange-500/10', border: 'border-orange-500/20', dot: 'bg-orange-400' },
  medium: { color: 'text-yellow-400', bg: 'bg-yellow-500/10', border: 'border-yellow-500/20', dot: 'bg-yellow-400' },
  low: { color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20', dot: 'bg-emerald-400' },
};

const statusConfig: Record<AlertStatus, { color: string; bg: string; border: string }> = {
  open: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/20' },
  investigating: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/20' },
  resolved: { color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20' },
  dismissed: { color: 'text-gray-400', bg: 'bg-gray-500/10', border: 'border-gray-500/20' },
};

export function AlertsPage({ onAlertSelect, onOpenMCP }: AlertsPageProps) {
  const { alerts, queuedCount, lastReleaseAt, lastAiAt, error, updateIncidentStatus } = useAlerts();
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<Severity | 'all'>('all');
  const [statusFilter, setStatusFilter] = useState<AlertStatus | 'all'>('all');
  const [updatingIncidentId, setUpdatingIncidentId] = useState<string | null>(null);

  const filteredAlerts = alerts.filter((alert) => {
    const matchesSearch =
      searchQuery === '' ||
      alert.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      alert.id.toLowerCase().includes(searchQuery.toLowerCase()) ||
      alert.description.toLowerCase().includes(searchQuery.toLowerCase());
    const matchesSeverity = severityFilter === 'all' || alert.severity === severityFilter;
    const matchesStatus = statusFilter === 'all' || alert.status === statusFilter;
    return matchesSearch && matchesSeverity && matchesStatus;
  }).sort((a, b) => {
    const at = new Date(a.timestamp).getTime();
    const bt = new Date(b.timestamp).getTime();
    if (Number.isNaN(at) && Number.isNaN(bt)) return 0;
    if (Number.isNaN(at)) return 1;
    if (Number.isNaN(bt)) return -1;
    return bt - at; // latest on top
  });

  const counts = {
    all: alerts.length,
    critical: alerts.filter((a) => a.severity === 'critical').length,
    high: alerts.filter((a) => a.severity === 'high').length,
    medium: alerts.filter((a) => a.severity === 'medium').length,
    low: alerts.filter((a) => a.severity === 'low').length,
    open: alerts.filter((a) => a.status === 'open').length,
    investigating: alerts.filter((a) => a.status === 'investigating').length,
    resolved: alerts.filter((a) => a.status === 'resolved').length,
    dismissed: alerts.filter((a) => a.status === 'dismissed').length,
  };

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Incidents</h1>
          <p className="text-sm text-gray-500 mt-1">Monitor and respond to normalized security incidents</p>
          <div className="mt-2 text-[11px] text-gray-500">
            Loaded incidents: <span className="text-gray-300">{alerts.length}</span>
            {queuedCount > 0 && (
              <>
                {' '}• Queued (next 4 min release): <span className="text-gray-300">{queuedCount}</span>
              </>
            )}
            {lastReleaseAt && (
              <>
                {' '}• Last release: <span className="text-gray-300">{new Date(lastReleaseAt).toLocaleTimeString()}</span>
              </>
            )}
            {lastAiAt && (
              <>
                {' '}• Last AI: <span className="text-gray-300">{new Date(lastAiAt).toLocaleTimeString()}</span>
              </>
            )}
          </div>
          {error && <div className="mt-2 text-[11px] text-red-400">Incident API error: {error}</div>}
        </div>
        <div className="flex items-center gap-2">
          <span className="text-xs text-gray-500">{filteredAlerts.length} incidents</span>
        </div>
      </div>

      {/* Severity Quick Filters */}
      <div className="flex flex-wrap items-center gap-2">
        {(['all', 'critical', 'high', 'medium', 'low'] as const).map((sev) => (
          <button
            key={sev}
            onClick={() => setSeverityFilter(sev)}
            className={cn(
              'px-3 py-1.5 rounded-lg text-xs font-medium border transition-all',
              severityFilter === sev
                ? sev === 'all'
                  ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-400'
                  : cn(severityConfig[sev].bg, severityConfig[sev].border, severityConfig[sev].color)
                : 'bg-gray-800/50 border-gray-700/50 text-gray-400 hover:bg-gray-700/50'
            )}
          >
            {sev === 'all' ? 'All' : sev.charAt(0).toUpperCase() + sev.slice(1)} ({sev === 'all' ? counts.all : counts[sev]})
          </button>
        ))}
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {(['all', 'open', 'investigating', 'resolved', 'dismissed'] as const).map((status) => (
          <button
            key={status}
            onClick={() => setStatusFilter(status)}
            className={cn(
              'px-3 py-1.5 rounded-lg text-xs font-medium border transition-all',
              statusFilter === status
                ? status === 'all'
                  ? 'bg-cyan-500/15 border-cyan-500/30 text-cyan-400'
                  : cn(statusConfig[status].bg, statusConfig[status].border, statusConfig[status].color)
                : 'bg-gray-800/50 border-gray-700/50 text-gray-400 hover:bg-gray-700/50'
            )}
          >
            {status === 'all' ? 'All Statuses' : status.charAt(0).toUpperCase() + status.slice(1)} ({counts[status]})
          </button>
        ))}
      </div>

      {/* Search and Filters */}
      <div className="flex flex-wrap items-center gap-3">
        <div className="relative flex-1 min-w-[250px]">
          <Search size={14} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
          <input
            type="text"
            placeholder="Search incidents by ID, title, or description..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="w-full pl-9 pr-4 py-2.5 rounded-lg bg-[#111827]/80 border border-gray-800/50 text-sm text-gray-200 placeholder-gray-600 focus:outline-none focus:border-cyan-500/50 focus:ring-1 focus:ring-cyan-500/20 transition-all"
          />
        </div>
        <div className="flex items-center gap-2">
          <Filter size={14} className="text-gray-500" />
          <select
            value={statusFilter}
            onChange={(e) => setStatusFilter(e.target.value as AlertStatus | 'all')}
            className="px-3 py-2.5 rounded-lg bg-[#111827]/80 border border-gray-800/50 text-sm text-gray-300 focus:outline-none focus:border-cyan-500/50 appearance-none cursor-pointer"
          >
            <option value="all">All Status</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </div>
      </div>

      {/* Incident Cards */}
      <div className="space-y-3">
        {filteredAlerts.map((alert) => {
          const sev = severityConfig[alert.severity];
          const stat = statusConfig[alert.status];
          return (
            <div
              key={alert.id}
              className={cn(
                'rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5 hover:border-gray-700/50 transition-all duration-300 group',
                alert.severity === 'critical' && 'border-l-2 border-l-red-500'
              )}
            >
              <div className="flex items-start gap-4">
                {/* Severity Indicator */}
                <div className={cn('mt-1 p-2 rounded-lg', sev.bg, 'border', sev.border)}>
                  <AlertTriangle size={16} className={sev.color} />
                </div>

                {/* Main Content */}
                <div className="flex-1 min-w-0">
                  <div className="flex items-center flex-wrap gap-2 mb-1">
                    <span className={cn('text-xs font-bold', sev.color)}>{alert.id}</span>
                    <span className={cn('text-[10px] px-2 py-0.5 rounded-full border font-semibold uppercase tracking-wider', sev.bg, sev.border, sev.color)}>
                      {alert.severity}
                    </span>
                    <span className={cn('text-[10px] px-2 py-0.5 rounded-full border font-medium', stat.bg, stat.border, stat.color)}>
                      {alert.status}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400 font-medium">
                      {alert.mitreId}
                    </span>
                  </div>

                  <h3 className="text-sm font-semibold text-white group-hover:text-cyan-300 transition-colors cursor-pointer" onClick={() => onAlertSelect(alert)}>
                    {alert.title}
                  </h3>

                  <p className="text-xs text-gray-500 mt-1.5 line-clamp-2">{alert.description}</p>

                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-3 text-[11px] text-gray-500">
                    <span className="flex items-center gap-1">
                      <Clock size={10} />
                      {new Date(alert.timestamp).toLocaleString()}
                    </span>
                    <span className="flex items-center gap-1">
                      <Server size={10} />
                      {alert.source}
                    </span>
                    <span className="flex items-center gap-1">
                      <Wifi size={10} />
                      {alert.sourceIP}
                    </span>
                    <span className="flex items-center gap-1">
                      <Tag size={10} />
                      {alert.category}
                    </span>
                  </div>

                  {/* AI Summary */}
                  <div className="mt-3 p-3 rounded-lg bg-violet-500/5 border border-violet-500/15">
                    <div className="flex items-center gap-1.5 mb-1">
                      <div className="h-1.5 w-1.5 rounded-full bg-violet-400 animate-pulse" />
                      <span className="text-[10px] font-semibold text-violet-400 uppercase tracking-wider">AI Analysis</span>
                      {alert.ai_model && (
                        <span className="ml-auto text-[10px] text-gray-500">
                          Severity: {alert.ai_model.severity.toUpperCase()}
                        </span>
                      )}
                    </div>
                    {alert.ai_model ? (
                      <div className="space-y-1">
                        <p className="text-xs text-gray-300 line-clamp-2">{alert.ai_model.summary}</p>
                        <div className="text-[10px] text-gray-500">
                          Category: <span className="text-gray-300">{alert.ai_model.category}</span>
                        </div>
                        <div className="text-[10px] text-gray-500 line-clamp-2">
                          Impact: <span className="text-gray-300">{alert.ai_model.impact}</span>
                        </div>
                        {alert.ai_model.indicators.length > 0 && (
                          <div className="text-[10px] text-gray-500 line-clamp-1">
                            Indicators: <span className="text-gray-300">{alert.ai_model.indicators.join(', ')}</span>
                          </div>
                        )}
                        {alert.ai_model.recommended_actions.length > 0 && (
                          <div className="text-[10px] text-gray-500 line-clamp-1">
                            Actions: <span className="text-gray-300">{alert.ai_model.recommended_actions.join(' • ')}</span>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p className="text-xs text-gray-400 line-clamp-2">{alert.aiSolution.summary}</p>
                    )}
                  </div>
                </div>

                {/* Actions */}
                <div className="flex flex-col gap-2 shrink-0">
                  <button
                    onClick={() => onAlertSelect(alert)}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500/10 border border-cyan-500/20 text-xs font-medium text-cyan-400 hover:bg-cyan-500/20 transition-all"
                  >
                    View Details
                    <ChevronRight size={12} />
                  </button>
                  <button
                    onClick={() => onOpenMCP(alert)}
                    className="flex items-center gap-1.5 px-3 py-2 rounded-lg bg-gradient-to-r from-violet-500/15 to-purple-500/15 border border-violet-500/25 text-xs font-medium text-violet-400 hover:from-violet-500/25 hover:to-purple-500/25 transition-all"
                  >
                    <Terminal size={12} />
                    Launch MCP
                  </button>
                  {alert.status !== 'resolved' && (
                    <button
                      onClick={async () => {
                        try {
                          setUpdatingIncidentId(alert.id);
                          await updateIncidentStatus(alert.id, 'resolved');
                        } finally {
                          setUpdatingIncidentId(null);
                        }
                      }}
                      disabled={updatingIncidentId === alert.id}
                      className="flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/20 text-xs font-medium text-emerald-400 hover:bg-emerald-500/20 transition-all disabled:opacity-60 disabled:cursor-not-allowed"
                    >
                      {updatingIncidentId === alert.id ? 'Resolving...' : 'Mark Resolved'}
                    </button>
                  )}
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {filteredAlerts.length === 0 && (
        <div className="flex flex-col items-center justify-center py-16 text-gray-500">
          <Search size={40} className="mb-4 text-gray-700" />
          <p className="text-sm font-medium">No incidents found</p>
          <p className="text-xs mt-1">Try adjusting your search or filter criteria</p>
        </div>
      )}
    </div>
  );
}
