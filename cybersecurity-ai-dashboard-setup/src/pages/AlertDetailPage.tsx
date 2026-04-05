import {
  ArrowLeft,
  Zap,
  Shield,
  Terminal,
  Clock,
  Server,
  Wifi,
  Target,
  CheckCircle2,
  ExternalLink,
  Brain,
  Gauge,
  BookOpen,
  Bug,
  Lightbulb,
  Cpu,
} from 'lucide-react';
import type { Alert } from '../data/mockData';
import { cn } from '../utils/cn';

interface AlertDetailPageProps {
  alert: Alert;
  onBack: () => void;
  onOpenMCP: (alert: Alert) => void;
}

export function AlertDetailPage({ alert, onBack, onOpenMCP }: AlertDetailPageProps) {
  const severityColors: Record<string, string> = {
    critical: 'text-red-400',
    high: 'text-orange-400',
    medium: 'text-yellow-400',
    low: 'text-emerald-400',
  };

  const severityBg: Record<string, string> = {
    critical: 'bg-red-500/10 border-red-500/20',
    high: 'bg-orange-500/10 border-orange-500/20',
    medium: 'bg-yellow-500/10 border-yellow-500/20',
    low: 'bg-emerald-500/10 border-emerald-500/20',
  };

  const riskColor = alert.aiSolution.riskScore >= 90 ? 'text-red-400' : alert.aiSolution.riskScore >= 70 ? 'text-orange-400' : alert.aiSolution.riskScore >= 50 ? 'text-yellow-400' : 'text-emerald-400';
  const riskBg = alert.aiSolution.riskScore >= 90 ? 'from-red-500 to-red-400' : alert.aiSolution.riskScore >= 70 ? 'from-orange-500 to-orange-400' : alert.aiSolution.riskScore >= 50 ? 'from-yellow-500 to-yellow-400' : 'from-emerald-500 to-emerald-400';

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="flex items-start gap-4">
          <button
            onClick={onBack}
            className="mt-1 p-2 rounded-lg bg-gray-800/50 border border-gray-700/50 hover:bg-gray-700/50 transition-colors"
          >
            <ArrowLeft size={16} className="text-gray-400" />
          </button>
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className={cn('text-sm font-bold', severityColors[alert.severity])}>{alert.id}</span>
              <span className={cn('text-[10px] px-2 py-0.5 rounded-full border font-semibold uppercase tracking-wider', severityBg[alert.severity], severityColors[alert.severity])}>
                {alert.severity}
              </span>
              <span className={cn(
                'text-[10px] px-2 py-0.5 rounded-full border font-medium',
                alert.status === 'open' ? 'bg-red-500/10 border-red-500/20 text-red-400' :
                alert.status === 'investigating' ? 'bg-amber-500/10 border-amber-500/20 text-amber-400' :
                'bg-emerald-500/10 border-emerald-500/20 text-emerald-400'
              )}>
                {alert.status}
              </span>
            </div>
            <h1 className="text-xl font-bold text-white">{alert.title}</h1>
            <p className="text-sm text-gray-500 mt-1">{alert.description}</p>
          </div>
        </div>
        <button
          onClick={() => onOpenMCP(alert)}
          className="flex items-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-violet-600 to-purple-600 text-sm font-semibold text-white shadow-lg shadow-violet-500/25 hover:shadow-violet-500/40 transition-all"
        >
          <Terminal size={16} />
          Launch MCP Dashboard
        </button>
      </div>

      {/* Alert Metadata */}
      <div className="grid grid-cols-2 md:grid-cols-4 lg:grid-cols-6 gap-3">
        {[
          { label: 'Source', value: alert.source, icon: <Server size={12} /> },
          { label: 'Source IP', value: alert.sourceIP, icon: <Wifi size={12} /> },
          { label: 'Dest IP', value: alert.destinationIP, icon: <Wifi size={12} /> },
          { label: 'Category', value: alert.category, icon: <Target size={12} /> },
          { label: 'MITRE Tactic', value: alert.mitreTactic, icon: <Shield size={12} /> },
          { label: 'Timestamp', value: new Date(alert.timestamp).toLocaleString(), icon: <Clock size={12} /> },
        ].map((item) => (
          <div key={item.label} className="rounded-lg bg-[#111827]/80 border border-gray-800/50 p-3">
            <div className="flex items-center gap-1.5 mb-1 text-gray-500">
              {item.icon}
              <span className="text-[10px] font-medium uppercase tracking-wider">{item.label}</span>
            </div>
            <p className="text-xs font-medium text-gray-300 truncate">{item.value}</p>
          </div>
        ))}
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* AI Analysis Panel */}
        <div className="lg:col-span-2 space-y-6">
          {/* AI Summary Card */}
          <div className="rounded-xl bg-gradient-to-br from-violet-500/5 to-purple-500/5 border border-violet-500/20 p-6">
            <div className="flex items-center gap-2 mb-4">
              <div className="p-2 rounded-lg bg-gradient-to-br from-violet-500 to-purple-600 shadow-lg shadow-violet-500/20">
                <Brain size={18} className="text-white" />
              </div>
              <div>
                <h2 className="text-sm font-bold text-white">AI Threat Analysis</h2>
                <p className="text-[10px] text-gray-500">Powered by AI SOC Engine v3.2</p>
              </div>
              <div className="ml-auto flex items-center gap-3">
                <div className="text-center">
                  <div className={cn('text-lg font-bold', riskColor)}>{alert.aiSolution.riskScore}</div>
                  <div className="text-[9px] text-gray-500 uppercase tracking-wider">Risk Score</div>
                </div>
                <div className="text-center">
                  <div className="text-lg font-bold text-cyan-400">{alert.aiSolution.confidence}%</div>
                  <div className="text-[9px] text-gray-500 uppercase tracking-wider">Confidence</div>
                </div>
              </div>
            </div>

            {/* Risk Gauge */}
            <div className="mb-4">
              <div className="h-2 rounded-full bg-gray-800 overflow-hidden">
                <div className={cn('h-full rounded-full bg-gradient-to-r transition-all duration-1000', riskBg)} style={{ width: `${alert.aiSolution.riskScore}%` }} />
              </div>
            </div>

            <div className="p-4 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/50">
              <div className="flex items-center gap-1.5 mb-2">
                <Zap size={12} className="text-violet-400" />
                <span className="text-[10px] font-semibold text-violet-400 uppercase tracking-wider">Summary</span>
              </div>
              <p className="text-sm text-gray-300 leading-relaxed">{alert.aiSolution.summary}</p>
            </div>
          </div>

          {/* Detailed Analysis */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <BookOpen size={16} className="text-cyan-400" />
              <h2 className="text-sm font-bold text-white">Detailed Analysis</h2>
            </div>
            <p className="text-sm text-gray-400 leading-relaxed">{alert.aiSolution.analysis}</p>
          </div>

          {/* Recommendations */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <Lightbulb size={16} className="text-amber-400" />
              <h2 className="text-sm font-bold text-white">Recommendations</h2>
            </div>
            <div className="space-y-2">
              {alert.aiSolution.recommendation.map((rec, index) => (
                <div key={index} className="flex items-start gap-3 p-3 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                  <div className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-cyan-500/10 border border-cyan-500/20 mt-0.5">
                    <span className="text-[9px] font-bold text-cyan-400">{index + 1}</span>
                  </div>
                  <p className="text-xs text-gray-300 leading-relaxed">{rec}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Automated Actions */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <Cpu size={16} className="text-emerald-400" />
              <h2 className="text-sm font-bold text-white">Automated Actions Taken</h2>
            </div>
            <div className="space-y-2">
              {alert.aiSolution.automatedActions.map((action, index) => (
                <div key={index} className="flex items-center gap-3 p-3 rounded-lg bg-emerald-500/5 border border-emerald-500/10">
                  <CheckCircle2 size={14} className="text-emerald-400 shrink-0" />
                  <p className="text-xs text-gray-300">{action}</p>
                  <span className="ml-auto text-[9px] text-emerald-500 font-medium whitespace-nowrap">Completed</span>
                </div>
              ))}
            </div>
          </div>

          {/* Threat Intelligence */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-6">
            <div className="flex items-center gap-2 mb-4">
              <Gauge size={16} className="text-blue-400" />
              <h2 className="text-sm font-bold text-white">Threat Intelligence</h2>
            </div>
            <p className="text-sm text-gray-400 leading-relaxed">{alert.aiSolution.threatIntelligence}</p>
          </div>
        </div>

        {/* Right Sidebar */}
        <div className="space-y-6">
          {/* IOC Details */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
            <h3 className="text-sm font-bold text-white mb-3">Indicator of Compromise</h3>
            <div className="space-y-3">
              <div>
                <span className="text-[10px] font-medium text-gray-500 uppercase tracking-wider">Type</span>
                <p className="text-xs text-gray-300 mt-0.5 font-mono">{alert.iocType}</p>
              </div>
              <div>
                <span className="text-[10px] font-medium text-gray-500 uppercase tracking-wider">Value</span>
                <p className="text-xs text-cyan-400 mt-0.5 font-mono break-all bg-cyan-500/5 border border-cyan-500/10 rounded px-2 py-1.5">
                  {alert.iocValue}
                </p>
              </div>
              <div>
                <span className="text-[10px] font-medium text-gray-500 uppercase tracking-wider">MITRE ATT&CK</span>
                <div className="flex items-center gap-2 mt-1">
                  <span className="text-xs font-mono text-blue-400 bg-blue-500/10 border border-blue-500/20 rounded px-2 py-0.5">{alert.mitreId}</span>
                  <span className="text-xs text-gray-400">{alert.mitreTactic}</span>
                </div>
              </div>
            </div>
          </div>

          {/* Affected Assets */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
            <h3 className="text-sm font-bold text-white mb-3">Affected Assets</h3>
            <div className="space-y-2">
              {alert.affectedAssets.map((asset) => (
                <div key={asset} className="flex items-center gap-2 p-2 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                  <Server size={12} className="text-gray-500 shrink-0" />
                  <span className="text-xs font-mono text-gray-300">{asset}</span>
                </div>
              ))}
            </div>
          </div>

          {/* Related CVEs */}
          {alert.aiSolution.relatedCVEs.length > 0 && (
            <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
              <h3 className="text-sm font-bold text-white mb-3">Related CVEs</h3>
              <div className="space-y-2">
                {alert.aiSolution.relatedCVEs.map((cve) => (
                  <div key={cve} className="flex items-center justify-between p-2 rounded-lg bg-red-500/5 border border-red-500/10">
                    <div className="flex items-center gap-2">
                      <Bug size={12} className="text-red-400" />
                      <span className="text-xs font-mono text-red-400">{cve}</span>
                    </div>
                    <ExternalLink size={10} className="text-gray-600" />
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* MCP Tools Available */}
          <div className="rounded-xl bg-gradient-to-br from-violet-500/5 to-purple-500/5 border border-violet-500/20 p-5">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-sm font-bold text-white">Available MCP Tools</h3>
              <span className="text-xs text-violet-400">{alert.mcpTools.length} tools</span>
            </div>
            <div className="space-y-2 mb-4">
              {alert.mcpTools.slice(0, 4).map((tool) => (
                <div key={tool.id} className="flex items-center gap-2 p-2 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                  <div className="h-6 w-6 rounded bg-violet-500/10 border border-violet-500/20 flex items-center justify-center">
                    <Terminal size={10} className="text-violet-400" />
                  </div>
                  <div className="flex-1 min-w-0">
                    <p className="text-[11px] font-medium text-gray-300 truncate">{tool.name}</p>
                    <p className="text-[9px] text-gray-500">{tool.category}</p>
                  </div>
                </div>
              ))}
              {alert.mcpTools.length > 4 && (
                <p className="text-[10px] text-gray-500 text-center">+{alert.mcpTools.length - 4} more tools</p>
              )}
            </div>
            <button
              onClick={() => onOpenMCP(alert)}
              className="w-full flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-violet-600 to-purple-600 text-xs font-semibold text-white shadow-lg shadow-violet-500/20 hover:shadow-violet-500/40 transition-all"
            >
              <Terminal size={14} />
              Open MCP Dashboard
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
