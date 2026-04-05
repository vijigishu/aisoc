import { useState, useEffect, useCallback } from 'react';
import {
  ArrowLeft,
  Terminal,
  Play,
  CheckCircle2,
  XCircle,
  Loader2,
  Shield,
  Search,
  Database,
  Globe,
  Code,
  Lock,
  Wifi,
  Eye,
  Filter as FilterIcon,
  Users,
  Activity,
  Zap,
  AlertTriangle,
} from 'lucide-react';
import type { Alert, MCPTool } from '../data/mockData';
import { cn } from '../utils/cn';

interface MCPDashboardProps {
  alert: Alert;
  onBack: () => void;
}

const categoryIcons: Record<string, React.ReactNode> = {
  Containment: <Shield size={14} />,
  Investigation: <Search size={14} />,
  Detection: <Eye size={14} />,
  Recovery: <Database size={14} />,
  Intelligence: <Globe size={14} />,
  Assessment: <Activity size={14} />,
  Prevention: <Lock size={14} />,
  Remediation: <Zap size={14} />,
};

const statusConfig = {
  ready: { color: 'text-cyan-400', bg: 'bg-cyan-500/10', border: 'border-cyan-500/20', icon: <Play size={12} /> },
  running: { color: 'text-amber-400', bg: 'bg-amber-500/10', border: 'border-amber-500/20', icon: <Loader2 size={12} className="animate-spin" /> },
  completed: { color: 'text-emerald-400', bg: 'bg-emerald-500/10', border: 'border-emerald-500/20', icon: <CheckCircle2 size={12} /> },
  failed: { color: 'text-red-400', bg: 'bg-red-500/10', border: 'border-red-500/20', icon: <XCircle size={12} /> },
};

const mockLogs: Record<string, string[]> = {};

function generateLogs(toolName: string): string[] {
  const timestamp = () => new Date().toISOString().split('T')[1].split('.')[0];
  return [
    `[${timestamp()}] Initializing ${toolName}...`,
    `[${timestamp()}] Connecting to security infrastructure...`,
    `[${timestamp()}] Authentication successful`,
    `[${timestamp()}] Loading target configuration...`,
    `[${timestamp()}] Scanning environment parameters...`,
    `[${timestamp()}] Executing primary analysis module...`,
    `[${timestamp()}] Processing results...`,
    `[${timestamp()}] Generating report...`,
    `[${timestamp()}] Operation completed successfully`,
    `[${timestamp()}] Results saved to incident report`,
  ];
}

export function MCPDashboard({ alert, onBack }: MCPDashboardProps) {
  const [tools, setTools] = useState<MCPTool[]>(alert.mcpTools);
  const [selectedTool, setSelectedTool] = useState<MCPTool | null>(null);
  const [logs, setLogs] = useState<Record<string, string[]>>({});
  const [runAll, setRunAll] = useState(false);

  const launchTool = useCallback((toolId: string) => {
    setTools((prev) =>
      prev.map((t) => (t.id === toolId ? { ...t, status: 'running' as const } : t))
    );

    const tool = tools.find((t) => t.id === toolId);
    if (tool) {
      const toolLogs = generateLogs(tool.name);
      mockLogs[toolId] = [];

      toolLogs.forEach((log, index) => {
        setTimeout(() => {
          mockLogs[toolId] = [...(mockLogs[toolId] || []), log];
          setLogs((prev) => ({ ...prev, [toolId]: [...(prev[toolId] || []), log] }));

          if (index === toolLogs.length - 1) {
            const success = Math.random() > 0.15;
            setTools((prev) =>
              prev.map((t) =>
                t.id === toolId
                  ? { ...t, status: success ? ('completed' as const) : ('failed' as const) }
                  : t
              )
            );
          }
        }, (index + 1) * 400);
      });
    }
  }, [tools]);

  useEffect(() => {
    if (runAll) {
      tools.forEach((tool, index) => {
        if (tool.status === 'ready') {
          setTimeout(() => launchTool(tool.id), index * 1500);
        }
      });
      setRunAll(false);
    }
  }, [runAll, tools, launchTool]);

  const completedCount = tools.filter((t) => t.status === 'completed').length;
  const runningCount = tools.filter((t) => t.status === 'running').length;
  const failedCount = tools.filter((t) => t.status === 'failed').length;
  const categories = [...new Set(tools.map((t) => t.category))];

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-start justify-between">
        <div className="flex items-start gap-4">
          <button onClick={onBack} className="mt-1 p-2 rounded-lg bg-gray-800/50 border border-gray-700/50 hover:bg-gray-700/50 transition-colors">
            <ArrowLeft size={16} className="text-gray-400" />
          </button>
          <div>
            <div className="flex items-center gap-2 mb-1">
              <Terminal size={18} className="text-violet-400" />
              <h1 className="text-xl font-bold text-white">MCP Response Dashboard</h1>
            </div>
            <p className="text-sm text-gray-500">
              Alert: <span className="text-cyan-400 font-medium">{alert.id}</span> — {alert.title}
            </p>
          </div>
        </div>
        <button
          onClick={() => setRunAll(true)}
          className="flex items-center gap-2 px-4 py-2.5 rounded-lg bg-gradient-to-r from-emerald-600 to-green-600 text-sm font-semibold text-white shadow-lg shadow-emerald-500/25 hover:shadow-emerald-500/40 transition-all"
        >
          <Play size={14} />
          Launch All MCPs
        </button>
      </div>

      {/* Stats */}
      <div className="grid grid-cols-4 gap-3">
        <div className="rounded-lg bg-[#111827]/80 border border-gray-800/50 p-3 text-center">
          <div className="text-lg font-bold text-white">{tools.length}</div>
          <div className="text-[10px] text-gray-500 uppercase tracking-wider">Total Tools</div>
        </div>
        <div className="rounded-lg bg-emerald-500/5 border border-emerald-500/15 p-3 text-center">
          <div className="text-lg font-bold text-emerald-400">{completedCount}</div>
          <div className="text-[10px] text-emerald-500 uppercase tracking-wider">Completed</div>
        </div>
        <div className="rounded-lg bg-amber-500/5 border border-amber-500/15 p-3 text-center">
          <div className="text-lg font-bold text-amber-400">{runningCount}</div>
          <div className="text-[10px] text-amber-500 uppercase tracking-wider">Running</div>
        </div>
        <div className="rounded-lg bg-red-500/5 border border-red-500/15 p-3 text-center">
          <div className="text-lg font-bold text-red-400">{failedCount}</div>
          <div className="text-[10px] text-red-500 uppercase tracking-wider">Failed</div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Tool Cards */}
        <div className="lg:col-span-2 space-y-4">
          {categories.map((category) => (
            <div key={category}>
              <div className="flex items-center gap-2 mb-3">
                <div className="p-1.5 rounded bg-violet-500/10 border border-violet-500/20 text-violet-400">
                  {categoryIcons[category] || <FilterIcon size={14} />}
                </div>
                <h3 className="text-xs font-semibold text-gray-400 uppercase tracking-wider">{category}</h3>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {tools
                  .filter((t) => t.category === category)
                  .map((tool) => {
                    const config = statusConfig[tool.status];
                    return (
                      <div
                        key={tool.id}
                        onClick={() => setSelectedTool(tool)}
                        className={cn(
                          'rounded-xl bg-[#111827]/80 border p-4 cursor-pointer transition-all duration-300 hover:border-gray-600/50',
                          selectedTool?.id === tool.id ? 'border-violet-500/40 ring-1 ring-violet-500/20' : 'border-gray-800/50'
                        )}
                      >
                        <div className="flex items-start justify-between mb-3">
                          <div className="flex items-center gap-2">
                            <div className={cn('p-1.5 rounded-lg', config.bg, 'border', config.border)}>
                              {getToolIcon(tool.icon)}
                            </div>
                            <div>
                              <h4 className="text-sm font-semibold text-white">{tool.name}</h4>
                              <p className="text-[10px] text-gray-500">{tool.category}</p>
                            </div>
                          </div>
                          <span className={cn('flex items-center gap-1 text-[10px] font-medium px-2 py-0.5 rounded-full', config.bg, 'border', config.border, config.color)}>
                            {config.icon}
                            {tool.status}
                          </span>
                        </div>
                        <p className="text-xs text-gray-500 mb-3">{tool.description}</p>
                        {tool.status === 'ready' && (
                          <button
                            onClick={(e) => {
                              e.stopPropagation();
                              launchTool(tool.id);
                            }}
                            className="w-full flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-gradient-to-r from-cyan-600/20 to-blue-600/20 border border-cyan-500/30 text-xs font-medium text-cyan-400 hover:from-cyan-600/30 hover:to-blue-600/30 transition-all"
                          >
                            <Play size={10} />
                            Launch
                          </button>
                        )}
                        {tool.status === 'running' && (
                          <div className="w-full h-1.5 rounded-full bg-gray-800 overflow-hidden">
                            <div className="h-full rounded-full bg-gradient-to-r from-amber-500 to-yellow-500 animate-pulse" style={{ width: '65%' }} />
                          </div>
                        )}
                        {tool.status === 'completed' && (
                          <div className="flex items-center gap-1.5 text-xs text-emerald-400">
                            <CheckCircle2 size={12} />
                            <span>Execution completed successfully</span>
                          </div>
                        )}
                        {tool.status === 'failed' && (
                          <div className="flex items-center gap-1.5 text-xs text-red-400">
                            <XCircle size={12} />
                            <span>Execution failed — retry available</span>
                          </div>
                        )}
                      </div>
                    );
                  })}
              </div>
            </div>
          ))}
        </div>

        {/* Live Terminal / Logs */}
        <div className="space-y-4">
          {/* Terminal */}
          <div className="rounded-xl bg-[#0a0e1a] border border-gray-800/50 overflow-hidden">
            <div className="flex items-center gap-2 px-4 py-2.5 bg-gray-900/50 border-b border-gray-800/50">
              <div className="flex gap-1.5">
                <div className="h-2.5 w-2.5 rounded-full bg-red-500" />
                <div className="h-2.5 w-2.5 rounded-full bg-yellow-500" />
                <div className="h-2.5 w-2.5 rounded-full bg-green-500" />
              </div>
              <span className="text-[10px] font-medium text-gray-500 ml-2">
                {selectedTool ? `${selectedTool.name} — Terminal` : 'MCP Terminal'}
              </span>
            </div>
            <div className="p-4 h-[400px] overflow-y-auto font-mono text-[11px] space-y-1">
              {selectedTool && logs[selectedTool.id] ? (
                logs[selectedTool.id].map((log, index) => (
                  <div key={index} className={cn(
                    'leading-relaxed',
                    log.includes('error') || log.includes('failed') ? 'text-red-400' :
                    log.includes('success') || log.includes('completed') ? 'text-emerald-400' :
                    log.includes('Initializing') || log.includes('Connecting') ? 'text-cyan-400' :
                    'text-gray-400'
                  )}>
                    {log}
                  </div>
                ))
              ) : (
                <div className="flex flex-col items-center justify-center h-full text-gray-600">
                  <Terminal size={32} className="mb-3" />
                  <p className="text-xs">Select a tool and launch to see output</p>
                  <p className="text-[10px] mt-1 text-gray-700">Click on any MCP tool card to view logs</p>
                </div>
              )}
              {selectedTool && logs[selectedTool.id] && (
                <div className="flex items-center gap-1 text-gray-600 mt-2">
                  <span className="animate-pulse">▊</span>
                </div>
              )}
            </div>
          </div>

          {/* Alert Context */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
            <div className="flex items-center gap-2 mb-3">
              <AlertTriangle size={14} className="text-amber-400" />
              <h3 className="text-sm font-bold text-white">Alert Context</h3>
            </div>
            <div className="space-y-2 text-xs">
              <div className="flex justify-between py-1.5 border-b border-gray-800/50">
                <span className="text-gray-500">Alert ID</span>
                <span className="text-cyan-400 font-mono">{alert.id}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-gray-800/50">
                <span className="text-gray-500">Severity</span>
                <span className={cn(
                  'font-semibold',
                  alert.severity === 'critical' ? 'text-red-400' :
                  alert.severity === 'high' ? 'text-orange-400' :
                  alert.severity === 'medium' ? 'text-yellow-400' : 'text-emerald-400'
                )}>{alert.severity.toUpperCase()}</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-gray-800/50">
                <span className="text-gray-500">Risk Score</span>
                <span className="text-white font-bold">{alert.aiSolution.riskScore}/100</span>
              </div>
              <div className="flex justify-between py-1.5 border-b border-gray-800/50">
                <span className="text-gray-500">MITRE ID</span>
                <span className="text-blue-400 font-mono">{alert.mitreId}</span>
              </div>
              <div className="flex justify-between py-1.5">
                <span className="text-gray-500">Source</span>
                <span className="text-gray-300">{alert.source}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}

function getToolIcon(iconName: string) {
  const iconMap: Record<string, React.ReactNode> = {
    shield: <Shield size={12} className="text-cyan-400" />,
    search: <Search size={12} className="text-cyan-400" />,
    scan: <Eye size={12} className="text-cyan-400" />,
    database: <Database size={12} className="text-cyan-400" />,
    globe: <Globe size={12} className="text-cyan-400" />,
    code: <Code size={12} className="text-cyan-400" />,
    ban: <XCircle size={12} className="text-cyan-400" />,
    'file-text': <Terminal size={12} className="text-cyan-400" />,
    key: <Lock size={12} className="text-cyan-400" />,
    'map-pin': <Globe size={12} className="text-cyan-400" />,
    'shield-off': <Shield size={12} className="text-cyan-400" />,
    binary: <Code size={12} className="text-cyan-400" />,
    'alert-triangle': <AlertTriangle size={12} className="text-cyan-400" />,
    activity: <Activity size={12} className="text-cyan-400" />,
    'user-x': <Users size={12} className="text-cyan-400" />,
    'log-out': <ArrowLeft size={12} className="text-cyan-400" />,
    'clipboard-list': <Terminal size={12} className="text-cyan-400" />,
    crosshair: <Eye size={12} className="text-cyan-400" />,
    'git-branch': <Activity size={12} className="text-cyan-400" />,
    radio: <Wifi size={12} className="text-cyan-400" />,
    lock: <Lock size={12} className="text-cyan-400" />,
    'trash-2': <XCircle size={12} className="text-cyan-400" />,
    'refresh-cw': <Zap size={12} className="text-cyan-400" />,
    mail: <Globe size={12} className="text-cyan-400" />,
    link: <Globe size={12} className="text-cyan-400" />,
    cloud: <Globe size={12} className="text-cyan-400" />,
    eye: <Eye size={12} className="text-cyan-400" />,
    users: <Users size={12} className="text-cyan-400" />,
    'dollar-sign': <Activity size={12} className="text-cyan-400" />,
    'wifi-off': <Wifi size={12} className="text-cyan-400" />,
    unlock: <Lock size={12} className="text-cyan-400" />,
    'shield-check': <Shield size={12} className="text-cyan-400" />,
    'git-merge': <Activity size={12} className="text-cyan-400" />,
    download: <Database size={12} className="text-cyan-400" />,
    package: <Database size={12} className="text-cyan-400" />,
    filter: <FilterIcon size={12} className="text-cyan-400" />,
    'x-circle': <XCircle size={12} className="text-cyan-400" />,
    terminal: <Terminal size={12} className="text-cyan-400" />,
  };
  return iconMap[iconName] || <Terminal size={12} className="text-cyan-400" />;
}
