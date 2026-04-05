import {
  AlertTriangle,
  Shield,
  Activity,
  Zap,
  TrendingUp,
  TrendingDown,
  Eye,
  Clock,
  Target,
  BarChart3,
  ArrowUpRight,
} from 'lucide-react';
import {
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  BarChart,
  Bar,
  RadarChart,
  PolarGrid,
  PolarAngleAxis,
  PolarRadiusAxis,
  Radar,
} from 'recharts';
import type { Page } from '../App';
import { cn } from '../utils/cn';
import { globalStats } from '../data/mockData';
import { useAlerts } from '../state/IncidentsContext';

interface DashboardPageProps {
  onNavigate: (page: Page) => void;
}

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

function getAnchorDate(timestamps: string[]): Date {
  const parsed = timestamps
    .map((timestamp) => new Date(timestamp))
    .filter((date) => !Number.isNaN(date.getTime()))
    .sort((a, b) => a.getTime() - b.getTime());

  return parsed.length > 0 ? parsed[parsed.length - 1] : new Date();
}

export function DashboardPage({ onNavigate }: DashboardPageProps) {
  const { alerts } = useAlerts();
  const anchorDate = getAnchorDate(alerts.map((alert) => alert.timestamp));
  const severityDistribution = [
    { name: 'Critical', value: alerts.filter((a) => a.severity === 'critical').length, color: '#ef4444' },
    { name: 'High', value: alerts.filter((a) => a.severity === 'high').length, color: '#f97316' },
    { name: 'Medium', value: alerts.filter((a) => a.severity === 'medium').length, color: '#eab308' },
    { name: 'Low', value: alerts.filter((a) => a.severity === 'low').length, color: '#22c55e' },
  ];
  const alertTrend = Array.from({ length: 24 }, (_, index) => {
    const bucket = new Date(anchorDate);
    bucket.setMinutes(0, 0, 0);
    bucket.setHours(bucket.getHours() - (23 - index));
    const nextBucket = new Date(bucket);
    nextBucket.setHours(nextBucket.getHours() + 1);
    const bucketAlerts = alerts.filter((alert) => {
      const time = new Date(alert.timestamp).getTime();
      return time >= bucket.getTime() && time < nextBucket.getTime();
    });
    return {
      time: bucket.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      critical: bucketAlerts.filter((a) => a.severity === 'critical').length,
      high: bucketAlerts.filter((a) => a.severity === 'high').length,
      medium: bucketAlerts.filter((a) => a.severity === 'medium').length,
      low: bucketAlerts.filter((a) => a.severity === 'low').length,
    };
  });
  const weeklyTrend = Array.from({ length: 7 }, (_, index) => {
    const bucket = new Date(anchorDate);
    bucket.setHours(0, 0, 0, 0);
    bucket.setDate(bucket.getDate() - (6 - index));
    const nextBucket = new Date(bucket);
    nextBucket.setDate(nextBucket.getDate() + 1);
    const bucketAlerts = alerts.filter((alert) => {
      const time = new Date(alert.timestamp).getTime();
      return time >= bucket.getTime() && time < nextBucket.getTime();
    });
    return {
      day: bucket.toLocaleDateString([], { weekday: 'short' }),
      alerts: bucketAlerts.length,
      resolved: bucketAlerts.filter((alert) => alert.status === 'resolved').length,
    };
  });
  const topAttackedAssets = Object.entries(
    alerts.reduce<Record<string, number>>((acc, alert) => {
      const key = alert.destinationIP !== 'N/A' ? alert.destinationIP : alert.sourceIP;
      if (!key || key === 'N/A') return acc;
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {})
  )
    .map(([name, attacks]) => ({ name, attacks, risk: Math.min(100, 40 + attacks * 15) }))
    .sort((a, b) => b.attacks - a.attacks)
    .slice(0, 5);
  const criticalAlerts = alerts
    .filter((a) => a.severity === 'critical')
    .slice()
    .sort((a, b) => new Date(b.timestamp).getTime() - new Date(a.timestamp).getTime());
  const statCards = [
    {
      title: 'Total Incidents',
      value: alerts.length.toLocaleString(),
      change: '+12.5%',
      trend: 'up' as const,
      icon: <AlertTriangle size={20} />,
      color: 'from-red-500 to-orange-500',
      shadowColor: 'shadow-red-500/20',
    },
    {
      title: 'Critical Incidents',
      value: severityDistribution[0].value.toLocaleString(),
      change: `${severityDistribution[0].value}`,
      trend: 'up' as const,
      icon: <Shield size={20} />,
      color: 'from-emerald-500 to-green-500',
      shadowColor: 'shadow-emerald-500/20',
    },
    {
      title: 'Open Incidents',
      value: alerts.filter((alert) => alert.status === 'open').length.toLocaleString(),
      change: `${alerts.filter((alert) => alert.status === 'open').length}`,
      trend: 'up' as const,
      icon: <Clock size={20} />,
      color: 'from-cyan-500 to-blue-500',
      shadowColor: 'shadow-cyan-500/20',
    },
    {
      title: 'AI Triaged',
      value: alerts.filter((alert) => alert.ai_model).length.toLocaleString(),
      change: `${Math.round((alerts.filter((alert) => alert.ai_model).length / Math.max(alerts.length, 1)) * 100)}%`,
      trend: 'up' as const,
      icon: <Zap size={20} />,
      color: 'from-violet-500 to-purple-500',
      shadowColor: 'shadow-violet-500/20',
    },
    {
      title: 'Active Incidents',
      value: alerts.filter((alert) => alert.status !== 'resolved' && alert.status !== 'dismissed').length.toString(),
      change: `${alerts.filter((alert) => alert.status === 'investigating').length} investigating`,
      trend: 'down' as const,
      icon: <Target size={20} />,
      color: 'from-amber-500 to-yellow-500',
      shadowColor: 'shadow-amber-500/20',
    },
    {
      title: 'Assets Impacted',
      value: new Set(alerts.flatMap((alert) => alert.affectedAssets)).size.toLocaleString(),
      change: `${topAttackedAssets.length} top assets`,
      trend: 'up' as const,
      icon: <Eye size={20} />,
      color: 'from-blue-500 to-indigo-500',
      shadowColor: 'shadow-blue-500/20',
    },
  ];

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
          <p className="text-sm text-gray-500 mt-1">Real-time security operations overview</p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20">
            <div className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="text-xs font-medium text-emerald-400">Live</span>
          </div>
          <div className="text-xs text-gray-500">
            Last updated: {new Date().toLocaleTimeString()}
          </div>
        </div>
      </div>

      {/* Stat Cards */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-4">
        {statCards.map((card) => (
          <div
            key={card.title}
            className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4 hover:border-gray-700/50 transition-all duration-300 group"
          >
            <div className="flex items-center justify-between mb-3">
              <div className={cn('p-2 rounded-lg bg-gradient-to-br', card.color, 'shadow-lg', card.shadowColor)}>
                <span className="text-white">{card.icon}</span>
              </div>
              <div className={cn(
                'flex items-center gap-0.5 text-xs font-medium',
                card.trend === 'down' && card.title === 'Avg Response Time' ? 'text-emerald-400' :
                card.trend === 'down' && card.title === 'Active Incidents' ? 'text-emerald-400' :
                card.trend === 'up' && card.title === 'Total Incidents' ? 'text-red-400' :
                'text-emerald-400'
              )}>
                {card.trend === 'up' ? <TrendingUp size={12} /> : <TrendingDown size={12} />}
                {card.change}
              </div>
            </div>
            <div className="text-xl font-bold text-white">{card.value}</div>
            <div className="text-xs text-gray-500 mt-1">{card.title}</div>
          </div>
        ))}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Incident Trend Chart */}
        <div className="lg:col-span-2 rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Incident Trend (24h)</h2>
              <p className="text-xs text-gray-500 mt-0.5">Live incident volume by severity</p>
            </div>
            <Activity size={16} className="text-gray-600" />
          </div>
          <ResponsiveContainer width="100%" height={260}>
            <AreaChart data={alertTrend}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
              <XAxis dataKey="time" stroke="#4b5563" fontSize={10} />
              <YAxis stroke="#4b5563" fontSize={10} />
              <Tooltip
                contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
                labelStyle={{ color: '#9ca3af' }}
              />
              <Area type="monotone" dataKey="critical" stackId="1" stroke="#ef4444" fill="#ef4444" fillOpacity={0.3} />
              <Area type="monotone" dataKey="high" stackId="1" stroke="#f97316" fill="#f97316" fillOpacity={0.3} />
              <Area type="monotone" dataKey="medium" stackId="1" stroke="#eab308" fill="#eab308" fillOpacity={0.2} />
              <Area type="monotone" dataKey="low" stackId="1" stroke="#22c55e" fill="#22c55e" fillOpacity={0.1} />
            </AreaChart>
          </ResponsiveContainer>
        </div>

        {/* Severity Distribution */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Severity Distribution</h2>
              <p className="text-xs text-gray-500 mt-0.5">Current incident breakdown</p>
            </div>
            <BarChart3 size={16} className="text-gray-600" />
          </div>
          <ResponsiveContainer width="100%" height={180}>
            <PieChart>
              <Pie
                data={severityDistribution}
                cx="50%"
                cy="50%"
                innerRadius={50}
                outerRadius={80}
                dataKey="value"
                stroke="none"
              >
                {severityDistribution.map((entry, index) => (
                  <Cell key={`cell-${index}`} fill={entry.color} />
                ))}
              </Pie>
              <Tooltip
                contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
              />
            </PieChart>
          </ResponsiveContainer>
          <div className="grid grid-cols-2 gap-2 mt-2">
            {severityDistribution.map((item) => (
              <div key={item.name} className="flex items-center gap-2">
                <div className="h-2 w-2 rounded-full" style={{ backgroundColor: item.color }} />
                <span className="text-xs text-gray-400">{item.name}: {item.value}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Second Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Weekly Trend */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Weekly Performance</h2>
              <p className="text-xs text-gray-500 mt-0.5">Incidents vs Resolved</p>
            </div>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <BarChart data={weeklyTrend}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
              <XAxis dataKey="day" stroke="#4b5563" fontSize={10} />
              <YAxis stroke="#4b5563" fontSize={10} />
              <Tooltip
                contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
              />
              <Bar dataKey="alerts" fill="#3b82f6" radius={[4, 4, 0, 0]} />
              <Bar dataKey="resolved" fill="#22c55e" radius={[4, 4, 0, 0]} />
            </BarChart>
          </ResponsiveContainer>
        </div>

        {/* MITRE Coverage */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">MITRE ATT&CK Coverage</h2>
              <p className="text-xs text-gray-500 mt-0.5">Detection capability by tactic</p>
            </div>
          </div>
          <ResponsiveContainer width="100%" height={220}>
            <RadarChart data={globalStats.mitreCoverage}>
              <PolarGrid stroke="#1f2937" />
              <PolarAngleAxis dataKey="tactic" stroke="#4b5563" fontSize={8} />
              <PolarRadiusAxis stroke="#4b5563" fontSize={8} />
              <Radar name="Coverage" dataKey="coverage" stroke="#06b6d4" fill="#06b6d4" fillOpacity={0.2} />
            </RadarChart>
          </ResponsiveContainer>
        </div>

        {/* Top Attacked Assets */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Top Attacked Assets</h2>
              <p className="text-xs text-gray-500 mt-0.5">By attack volume</p>
            </div>
          </div>
          <div className="space-y-3">
            {topAttackedAssets.map((asset) => (
              <div key={asset.name} className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-gray-300">{asset.name}</span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-gray-500">{asset.attacks} attacks</span>
                    <span className={cn(
                      'text-xs font-semibold px-1.5 py-0.5 rounded',
                      asset.risk >= 90 ? 'bg-red-500/10 text-red-400' :
                      asset.risk >= 80 ? 'bg-orange-500/10 text-orange-400' :
                      'bg-yellow-500/10 text-yellow-400'
                    )}>
                      {asset.risk}
                    </span>
                  </div>
                </div>
                <div className="h-1.5 rounded-full bg-gray-800">
                  <div
                    className={cn(
                      'h-full rounded-full transition-all duration-500',
                      asset.risk >= 90 ? 'bg-gradient-to-r from-red-500 to-red-400' :
                      asset.risk >= 80 ? 'bg-gradient-to-r from-orange-500 to-orange-400' :
                      'bg-gradient-to-r from-yellow-500 to-yellow-400'
                    )}
                    style={{ width: `${asset.risk}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Third Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Recent Critical Incidents */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Recent Critical Incidents</h2>
              <p className="text-xs text-gray-500 mt-0.5">Requires immediate attention</p>
            </div>
            <button
              onClick={() => onNavigate('alerts')}
              className="flex items-center gap-1 text-xs text-cyan-400 hover:text-cyan-300 transition-colors"
            >
              View All <ArrowUpRight size={12} />
            </button>
          </div>
          <div className="space-y-2">
            {criticalAlerts.map((alert) => (
              <div
                key={alert.id}
                className="flex items-start gap-3 p-3 rounded-lg bg-red-500/5 border border-red-500/10 hover:border-red-500/20 transition-colors cursor-pointer"
                onClick={() => onNavigate('alerts')}
              >
                <div className="mt-0.5">
                  <AlertTriangle size={14} className="text-red-400" />
                </div>
                <div className="flex-1 min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="text-xs font-semibold text-red-400">{alert.id}</span>
                    <span className={cn(
                      'text-[10px] px-1.5 py-0.5 rounded-full border font-medium',
                      severityBg[alert.severity],
                      severityColors[alert.severity]
                    )}>
                      {alert.severity.toUpperCase()}
                    </span>
                  </div>
                  <p className="text-xs text-gray-300 mt-1 truncate">{alert.title}</p>
                  <div className="flex items-center gap-2 mt-1.5 text-[10px] text-gray-500">
                    <span>{alert.source}</span>
                    <span>•</span>
                    <span>{new Date(alert.timestamp).toLocaleString()}</span>
                  </div>
                </div>
                <span className={cn(
                  'text-[10px] px-2 py-0.5 rounded-full font-medium whitespace-nowrap',
                  alert.status === 'open' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                  alert.status === 'investigating' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' :
                  'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
                )}>
                  {alert.status}
                </span>
              </div>
            ))}
          </div>
        </div>

        {/* Geo Attack Origins */}
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-white">Attack Origins</h2>
              <p className="text-xs text-gray-500 mt-0.5">Geographic distribution of attacks</p>
            </div>
          </div>
          <div className="space-y-3">
            {globalStats.geoAttacks.map((geo) => (
              <div key={geo.country} className="space-y-1.5">
                <div className="flex items-center justify-between">
                  <span className="text-xs font-medium text-gray-300">{geo.country}</span>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-gray-500">{geo.attacks.toLocaleString()}</span>
                    <span className="text-xs font-semibold text-gray-400">{geo.percentage}%</span>
                  </div>
                </div>
                <div className="h-1.5 rounded-full bg-gray-800">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500 transition-all duration-500"
                    style={{ width: `${geo.percentage * 3}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
