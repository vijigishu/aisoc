import { useEffect, useMemo, useState } from 'react';
import {
  Globe,
  AlertTriangle,
  Shield,
  ExternalLink,
  TrendingUp,
  Eye,
  Clock,
  Search,
  Bug,
  Crosshair,
  Skull,
  Activity,
} from 'lucide-react';
import { BarChart, Bar, XAxis, YAxis, CartesianGrid, Tooltip, ResponsiveContainer, Cell } from 'recharts';
import { cn } from '../utils/cn';

interface ThreatFeed {
  id: string;
  title: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  source: string;
  timestamp: string;
  category: string;
  description: string;
  iocs: string[];
  url?: string;
}

const threatFeeds: ThreatFeed[] = [
  {
    id: 'TF-001',
    title: 'LockBit 3.0 New Variant Targeting Healthcare',
    severity: 'critical',
    source: 'CISA Advisory',
    timestamp: '2024-12-15T12:00:00Z',
    category: 'Ransomware',
    description: 'New LockBit 3.0 variant with enhanced encryption and anti-analysis capabilities targeting healthcare organizations globally.',
    iocs: ['a3b2c1d4e5f6...', '185.220.101.34', 'lockbit-decrypt.onion'],
  },
  {
    id: 'TF-002',
    title: 'APT29 Campaign Using Novel C2 Infrastructure',
    severity: 'high',
    source: 'Mandiant',
    timestamp: '2024-12-15T10:00:00Z',
    category: 'APT',
    description: 'APT29 (Cozy Bear) observed using new C2 infrastructure leveraging legitimate cloud services for data exfiltration.',
    iocs: ['cozy-update.azurewebsites.net', '91.215.85.142', '45.33.32.156'],
  },
  {
    id: 'TF-003',
    title: 'Critical Log4j Bypass Discovered',
    severity: 'critical',
    source: 'NVD',
    timestamp: '2024-12-15T08:00:00Z',
    category: 'Vulnerability',
    description: 'New bypass technique for Log4j WAF rules using Unicode character substitution and nested JNDI lookups.',
    iocs: ['${${lower:j}ndi:...}', 'exploit-kit-47.com'],
  },
  {
    id: 'TF-004',
    title: 'Evilginx2 Phishing Kit Mass Distribution',
    severity: 'high',
    source: 'PhishTank',
    timestamp: '2024-12-14T22:00:00Z',
    category: 'Phishing',
    description: 'New Evilginx2 phishing kit being sold on dark web forums with pre-configured templates for major cloud providers.',
    iocs: ['microsoft365-auth.security-update.net', '203.0.113.45'],
  },
  {
    id: 'TF-005',
    title: 'Supply Chain Attack on NPM Packages',
    severity: 'medium',
    source: 'GitHub Advisory',
    timestamp: '2024-12-14T18:00:00Z',
    category: 'Supply Chain',
    description: 'Malicious code injected into 12 popular NPM packages affecting over 500,000 weekly downloads.',
    iocs: ['malicious-pkg-01', 'cdn-analytics.evil.com', 'npm-telemetry.cc'],
  },
  {
    id: 'TF-006',
    title: 'New Cobalt Strike Beacon Loader Technique',
    severity: 'high',
    source: 'CrowdStrike Intel',
    timestamp: '2024-12-14T15:00:00Z',
    category: 'Malware',
    description: 'FIN7 deploying Cobalt Strike beacons using novel DLL sideloading technique via legitimate Microsoft binaries.',
    iocs: ['svchost_update.exe', 'cdn-update.serveirc.com'],
  },
];

const aptGroups = [
  { name: 'APT29 (Cozy Bear)', origin: 'Russia', activity: 'High', targets: 'Government, Energy', lastSeen: '2 hours ago', risk: 95 },
  { name: 'APT41 (Winnti)', origin: 'China', activity: 'High', targets: 'Technology, Healthcare', lastSeen: '5 hours ago', risk: 92 },
  { name: 'Lazarus Group', origin: 'North Korea', activity: 'Medium', targets: 'Financial, Crypto', lastSeen: '1 day ago', risk: 88 },
  { name: 'FIN7', origin: 'Russia', activity: 'High', targets: 'Retail, Hospitality', lastSeen: '3 hours ago', risk: 85 },
  { name: 'APT28 (Fancy Bear)', origin: 'Russia', activity: 'Medium', targets: 'Government, Defense', lastSeen: '12 hours ago', risk: 82 },
  { name: 'Storm-1575', origin: 'Unknown', activity: 'High', targets: 'Enterprise, BEC', lastSeen: '6 hours ago', risk: 78 },
];

const vulnerabilities = [
  { id: 'CVE-2024-38112', score: 9.8, status: 'Active Exploit', product: 'Windows MSHTML', published: '2024-12-10' },
  { id: 'CVE-2024-22120', score: 9.1, status: 'Active Exploit', product: 'Zabbix Server', published: '2024-12-08' },
  { id: 'CVE-2024-1071', score: 8.8, status: 'PoC Available', product: 'WordPress Plugin', published: '2024-12-05' },
  { id: 'CVE-2024-26209', score: 8.5, status: 'Active Exploit', product: 'Windows NTLM', published: '2024-12-03' },
  { id: 'CVE-2023-44487', score: 7.5, status: 'Widely Exploited', product: 'HTTP/2 Protocol', published: '2024-11-28' },
];

const API_BASE_URL = import.meta.env.VITE_API_BASE_URL || 'http://localhost:8000';

type LiveVulnerability = {
  id: string;
  score: number;
  status: string;
  product: string;
  published: string;
  severity?: string;
  url?: string;
};

type ThreatIntelApiPayload = {
  ok: boolean;
  feeds?: ThreatFeed[];
  vulnerabilities?: LiveVulnerability[];
  stats?: {
    activeThreats?: number;
    criticalCves?: number;
    aptGroupsTracked?: number;
    iocCount?: number;
    threatfoxEnabled?: boolean;
  };
};

export function ThreatIntelPage() {
  const [searchQuery, setSearchQuery] = useState('');
  const [liveFeeds, setLiveFeeds] = useState<ThreatFeed[]>(threatFeeds);
  const [liveVulnerabilities, setLiveVulnerabilities] = useState<LiveVulnerability[]>(vulnerabilities);
  const [stats, setStats] = useState({
    activeThreats: 247,
    criticalCves: 34,
    aptGroupsTracked: 23,
    iocCount: 12400,
    threatfoxEnabled: false,
  });
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let cancelled = false;

    const loadThreatIntel = async () => {
      try {
        const response = await fetch(`${API_BASE_URL}/api/threat-intel`);
        const text = await response.text();
        const payload = JSON.parse(text) as ThreatIntelApiPayload;

        if (!response.ok) {
          const message = (payload as any)?.detail?.error ?? text;
          throw new Error(message);
        }

        if (cancelled) return;

        if (Array.isArray(payload.feeds) && payload.feeds.length > 0) {
          setLiveFeeds(payload.feeds);
        }
        if (Array.isArray(payload.vulnerabilities) && payload.vulnerabilities.length > 0) {
          setLiveVulnerabilities(payload.vulnerabilities);
        }
        if (payload.stats) {
          setStats({
            activeThreats: payload.stats.activeThreats ?? 247,
            criticalCves: payload.stats.criticalCves ?? 34,
            aptGroupsTracked: payload.stats.aptGroupsTracked ?? 23,
            iocCount: payload.stats.iocCount ?? 12400,
            threatfoxEnabled: payload.stats.threatfoxEnabled ?? false,
          });
        }
        setError(null);
      } catch (e) {
        if (cancelled) return;
        setError(e instanceof Error ? e.message : String(e));
      }
    };

    void loadThreatIntel();
    const timer = window.setInterval(() => void loadThreatIntel(), 15 * 60 * 1000);

    return () => {
      cancelled = true;
      window.clearInterval(timer);
    };
  }, []);

  const filteredFeeds = liveFeeds.filter(
    (feed) =>
      searchQuery === '' ||
      feed.title.toLowerCase().includes(searchQuery.toLowerCase()) ||
      feed.category.toLowerCase().includes(searchQuery.toLowerCase())
  );
  const vulnerabilityItems = useMemo(() => liveVulnerabilities, [liveVulnerabilities]);
  const attackCategoryData = useMemo(() => {
    const palette = ['#ef4444', '#f97316', '#eab308', '#3b82f6', '#06b6d4', '#8b5cf6', '#6b7280'];
    const counts = liveFeeds.reduce<Record<string, number>>((acc, feed) => {
      const key = feed.category || 'Other';
      acc[key] = (acc[key] || 0) + 1;
      return acc;
    }, {});

    return Object.entries(counts)
      .map(([name, value], index) => ({
        name,
        value,
        color: palette[index % palette.length],
      }))
      .sort((a, b) => b.value - a.value);
  }, [liveFeeds]);

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Threat Intelligence</h1>
          <p className="text-sm text-gray-500 mt-1">Real-time threat feeds, APT tracking, and vulnerability intelligence</p>
          {error && <div className="mt-2 text-[11px] text-amber-400">Live feed fallback in use: {error}</div>}
          {!error && !stats.threatfoxEnabled && (
            <div className="mt-2 text-[11px] text-cyan-400">Global IOC feed is optional. Add `THREATFOX_AUTH_KEY` in backend `.env` to enable daily threat activity.</div>
          )}
        </div>
        <div className="flex items-center gap-2 px-3 py-1.5 rounded-lg bg-emerald-500/10 border border-emerald-500/20">
          <div className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-xs font-medium text-emerald-400">Feeds Active</span>
        </div>
      </div>

      {/* Stats Row */}
      <div className="grid grid-cols-2 md:grid-cols-4 gap-4">
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4">
          <div className="flex items-center gap-2 mb-2">
            <AlertTriangle size={14} className="text-red-400" />
            <span className="text-xs text-gray-500">Active Threats</span>
          </div>
          <div className="text-xl font-bold text-white">{stats.activeThreats}</div>
          <div className="flex items-center gap-1 text-[10px] text-red-400 mt-1">
            <TrendingUp size={10} /> {stats.threatfoxEnabled ? 'daily IOC feed' : 'KEV-backed fallback'}
          </div>
        </div>
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4">
          <div className="flex items-center gap-2 mb-2">
            <Bug size={14} className="text-orange-400" />
            <span className="text-xs text-gray-500">Critical CVEs</span>
          </div>
          <div className="text-xl font-bold text-white">{stats.criticalCves}</div>
          <div className="flex items-center gap-1 text-[10px] text-orange-400 mt-1">
            <TrendingUp size={10} /> live NVD feed
          </div>
        </div>
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4">
          <div className="flex items-center gap-2 mb-2">
            <Skull size={14} className="text-violet-400" />
            <span className="text-xs text-gray-500">APT Groups Tracked</span>
          </div>
          <div className="text-xl font-bold text-white">{stats.aptGroupsTracked}</div>
          <div className="flex items-center gap-1 text-[10px] text-violet-400 mt-1">
            <Activity size={10} /> 6 active
          </div>
        </div>
        <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4">
          <div className="flex items-center gap-2 mb-2">
            <Eye size={14} className="text-cyan-400" />
            <span className="text-xs text-gray-500">IOCs Collected</span>
          </div>
          <div className="text-xl font-bold text-white">{stats.iocCount}</div>
          <div className="flex items-center gap-1 text-[10px] text-cyan-400 mt-1">
            <TrendingUp size={10} /> {stats.threatfoxEnabled ? 'ThreatFox + KEV' : 'NVD + KEV only'}
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Threat Feeds */}
        <div className="lg:col-span-2 space-y-4">
          <div className="flex items-center justify-between">
            <h2 className="text-sm font-bold text-white">Latest Threat Feeds</h2>
            <div className="relative w-64">
              <Search size={12} className="absolute left-3 top-1/2 -translate-y-1/2 text-gray-500" />
              <input
                type="text"
                placeholder="Search feeds..."
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                className="w-full pl-8 pr-3 py-2 rounded-lg bg-[#111827]/80 border border-gray-800/50 text-xs text-gray-200 placeholder-gray-600 focus:outline-none focus:border-cyan-500/50"
              />
            </div>
          </div>

          <div className="space-y-3">
            {filteredFeeds.map((feed) => (
              <div key={feed.id} className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-4 hover:border-gray-700/50 transition-all">
                <div className="flex items-start justify-between mb-2">
                  <div className="flex items-center gap-2">
                    <span className={cn(
                      'text-[10px] px-2 py-0.5 rounded-full border font-semibold uppercase tracking-wider',
                      feed.severity === 'critical' ? 'bg-red-500/10 border-red-500/20 text-red-400' :
                      feed.severity === 'high' ? 'bg-orange-500/10 border-orange-500/20 text-orange-400' :
                      'bg-yellow-500/10 border-yellow-500/20 text-yellow-400'
                    )}>
                      {feed.severity}
                    </span>
                    <span className="text-[10px] px-2 py-0.5 rounded-full bg-blue-500/10 border border-blue-500/20 text-blue-400">
                      {feed.category}
                    </span>
                  </div>
                  <div className="flex items-center gap-1 text-[10px] text-gray-500">
                    <Clock size={10} />
                    {new Date(feed.timestamp).toLocaleString()}
                  </div>
                </div>
                <h3 className="text-sm font-semibold text-white mb-1">{feed.title}</h3>
                <p className="text-xs text-gray-500 mb-3">{feed.description}</p>
                <div className="flex items-center justify-between">
                  <div className="flex items-center gap-1 text-[10px] text-gray-500">
                    <Globe size={10} />
                    {feed.source}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-[10px] text-gray-500">{feed.iocs.length} IOCs</span>
                    {feed.url ? (
                      <a href={feed.url} target="_blank" rel="noreferrer" className="text-gray-600 hover:text-cyan-400">
                        <ExternalLink size={10} />
                      </a>
                    ) : (
                      <ExternalLink size={10} className="text-gray-600" />
                    )}
                  </div>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Right Column */}
        <div className="space-y-6">
          {/* APT Groups */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
            <div className="flex items-center gap-2 mb-4">
              <Crosshair size={14} className="text-red-400" />
              <h3 className="text-sm font-bold text-white">Active APT Groups</h3>
            </div>
            <div className="space-y-3">
              {aptGroups.map((apt) => (
                <div key={apt.name} className="p-3 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-xs font-semibold text-white">{apt.name}</span>
                    <span className={cn(
                      'text-[9px] px-1.5 py-0.5 rounded font-medium',
                      apt.activity === 'High' ? 'bg-red-500/10 text-red-400' : 'bg-amber-500/10 text-amber-400'
                    )}>
                      {apt.activity}
                    </span>
                  </div>
                  <div className="flex items-center gap-2 text-[10px] text-gray-500 mb-2">
                    <span>Origin: {apt.origin}</span>
                    <span>•</span>
                    <span>Last: {apt.lastSeen}</span>
                  </div>
                  <div className="flex items-center gap-2">
                    <div className="flex-1 h-1 rounded-full bg-gray-800">
                      <div
                        className={cn(
                          'h-full rounded-full',
                          apt.risk >= 90 ? 'bg-red-500' : apt.risk >= 80 ? 'bg-orange-500' : 'bg-yellow-500'
                        )}
                        style={{ width: `${apt.risk}%` }}
                      />
                    </div>
                    <span className="text-[10px] font-medium text-gray-400">{apt.risk}</span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Critical Vulnerabilities */}
          <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
            <div className="flex items-center gap-2 mb-4">
              <Bug size={14} className="text-orange-400" />
              <h3 className="text-sm font-bold text-white">Critical Vulnerabilities</h3>
            </div>
            <div className="space-y-2">
              {vulnerabilityItems.map((vuln) => (
                <div key={vuln.id} className="flex items-center justify-between p-2.5 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                  <div>
                    <div className="flex items-center gap-2">
                      <span className="text-xs font-mono text-cyan-400">{vuln.id}</span>
                      {vuln.url && (
                        <a href={vuln.url} target="_blank" rel="noreferrer" className="text-gray-600 hover:text-cyan-400">
                          <ExternalLink size={10} />
                        </a>
                      )}
                    </div>
                    <p className="text-[10px] text-gray-500 mt-0.5">{vuln.product}</p>
                  </div>
                  <div className="text-right">
                    <span className={cn(
                      'text-xs font-bold',
                      vuln.score >= 9 ? 'text-red-400' : vuln.score >= 8 ? 'text-orange-400' : 'text-yellow-400'
                    )}>
                      {vuln.score}
                    </span>
                    <p className={cn(
                      'text-[9px] font-medium',
                      vuln.status.includes('Active') ? 'text-red-400' : 'text-amber-400'
                    )}>
                      {vuln.status}
                    </p>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Attack Category Chart */}
      <div className="rounded-xl bg-[#111827]/80 border border-gray-800/50 p-5">
        <div className="flex items-center gap-2 mb-4">
          <Shield size={14} className="text-cyan-400" />
          <h3 className="text-sm font-bold text-white">Attack Categories Distribution</h3>
        </div>
        <ResponsiveContainer width="100%" height={250}>
          <BarChart data={attackCategoryData} layout="vertical">
            <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
            <XAxis type="number" stroke="#4b5563" fontSize={10} />
            <YAxis dataKey="name" type="category" stroke="#4b5563" fontSize={10} width={80} />
            <Tooltip
              contentStyle={{ backgroundColor: '#1f2937', border: '1px solid #374151', borderRadius: '8px', fontSize: '12px' }}
            />
            <Bar dataKey="value" radius={[0, 4, 4, 0]}>
              {attackCategoryData.map((entry, index) => (
                <Cell key={`cell-${index}`} fill={entry.color} />
              ))}
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      </div>
    </div>
  );
}
