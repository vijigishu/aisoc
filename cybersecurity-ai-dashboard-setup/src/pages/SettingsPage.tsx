import { useState } from 'react';
import {
  Settings,
  Bell,
  Shield,
  Users,
  Database,
  Zap,
  Globe,
  Lock,
  Mail,
  Smartphone,
  Cloud,
  Terminal,
  CheckCircle2,
  ToggleLeft,
  ToggleRight,
} from 'lucide-react';
import { cn } from '../utils/cn';

interface ToggleProps {
  enabled: boolean;
  onToggle: () => void;
  label: string;
  description: string;
}

function Toggle({ enabled, onToggle, label, description }: ToggleProps) {
  return (
    <div className="flex items-center justify-between py-3 border-b border-gray-800/30 last:border-0">
      <div>
        <p className="text-sm font-medium text-gray-200">{label}</p>
        <p className="text-xs text-gray-500 mt-0.5">{description}</p>
      </div>
      <button onClick={onToggle} className="shrink-0 ml-4">
        {enabled ? (
          <ToggleRight size={28} className="text-cyan-400" />
        ) : (
          <ToggleLeft size={28} className="text-gray-600" />
        )}
      </button>
    </div>
  );
}

type SettingsTab = 'general' | 'notifications' | 'security' | 'integrations' | 'ai-engine' | 'mcp';

const tabs: { id: SettingsTab; label: string; icon: React.ReactNode }[] = [
  { id: 'general', label: 'General', icon: <Settings size={14} /> },
  { id: 'notifications', label: 'Notifications', icon: <Bell size={14} /> },
  { id: 'security', label: 'Security', icon: <Shield size={14} /> },
  { id: 'integrations', label: 'Integrations', icon: <Globe size={14} /> },
  { id: 'ai-engine', label: 'AI Engine', icon: <Zap size={14} /> },
  { id: 'mcp', label: 'MCP Config', icon: <Terminal size={14} /> },
];

export function SettingsPage() {
  const [activeTab, setActiveTab] = useState<SettingsTab>('general');
  const [settings, setSettings] = useState({
    darkMode: true,
    autoRefresh: true,
    soundAlerts: false,
    emailNotifications: true,
    smsAlerts: true,
    slackIntegration: true,
    criticalAlerts: true,
    highAlerts: true,
    mediumAlerts: false,
    lowAlerts: false,
    twoFactorAuth: true,
    ipWhitelist: true,
    sessionTimeout: true,
    auditLogging: true,
    encryptionAtRest: true,
    apiRateLimit: true,
    crowdstrike: true,
    splunk: true,
    sentinel: true,
    cloudflare: true,
    paloAlto: false,
    autoAnalysis: true,
    autoContainment: false,
    autoRemediation: false,
    threatHunting: true,
    anomalyDetection: true,
    mcpAutoLaunch: false,
    mcpParallelExec: true,
    mcpLogging: true,
    mcpApproval: true,
  });

  const toggleSetting = (key: keyof typeof settings) => {
    setSettings((prev) => ({ ...prev, [key]: !prev[key] }));
  };

  return (
    <div className="p-6 space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-2xl font-bold text-white">Settings</h1>
        <p className="text-sm text-gray-500 mt-1">Configure your AI SOC platform</p>
      </div>

      <div className="flex gap-6">
        {/* Tab Navigation */}
        <div className="w-48 shrink-0 space-y-1">
          {tabs.map((tab) => (
            <button
              key={tab.id}
              onClick={() => setActiveTab(tab.id)}
              className={cn(
                'w-full flex items-center gap-2.5 px-3 py-2.5 rounded-lg text-sm font-medium transition-all',
                activeTab === tab.id
                  ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20'
                  : 'text-gray-400 hover:bg-gray-800/50 hover:text-gray-300'
              )}
            >
              {tab.icon}
              {tab.label}
            </button>
          ))}
        </div>

        {/* Content */}
        <div className="flex-1 rounded-xl bg-[#111827]/80 border border-gray-800/50 p-6">
          {activeTab === 'general' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">General Settings</h2>
              <p className="text-xs text-gray-500 mb-6">Configure general platform behavior</p>
              <div className="space-y-1">
                <Toggle enabled={settings.darkMode} onToggle={() => toggleSetting('darkMode')} label="Dark Mode" description="Enable dark theme for the platform" />
                <Toggle enabled={settings.autoRefresh} onToggle={() => toggleSetting('autoRefresh')} label="Auto Refresh" description="Automatically refresh dashboard data every 30 seconds" />
                <Toggle enabled={settings.soundAlerts} onToggle={() => toggleSetting('soundAlerts')} label="Sound Alerts" description="Play sound for critical security alerts" />
              </div>

              <div className="mt-6 space-y-4">
                <h3 className="text-sm font-semibold text-white">Data Retention</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Alert Retention (days)</label>
                    <input
                      type="number"
                      defaultValue={90}
                      className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Log Retention (days)</label>
                    <input
                      type="number"
                      defaultValue={365}
                      className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50"
                    />
                  </div>
                </div>
              </div>

              <div className="mt-6 space-y-4">
                <h3 className="text-sm font-semibold text-white">Display Preferences</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Timezone</label>
                    <select className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50 appearance-none">
                      <option>UTC</option>
                      <option>EST</option>
                      <option>PST</option>
                      <option>GMT</option>
                      <option>IST</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Date Format</label>
                    <select className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50 appearance-none">
                      <option>YYYY-MM-DD</option>
                      <option>MM/DD/YYYY</option>
                      <option>DD/MM/YYYY</option>
                    </select>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'notifications' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">Notification Settings</h2>
              <p className="text-xs text-gray-500 mb-6">Configure alert notification channels and preferences</p>

              <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2"><Mail size={14} className="text-cyan-400" /> Channels</h3>
              <div className="space-y-1 mb-6">
                <Toggle enabled={settings.emailNotifications} onToggle={() => toggleSetting('emailNotifications')} label="Email Notifications" description="Send alerts to configured email addresses" />
                <Toggle enabled={settings.smsAlerts} onToggle={() => toggleSetting('smsAlerts')} label="SMS Alerts" description="Send critical alerts via SMS" />
                <Toggle enabled={settings.slackIntegration} onToggle={() => toggleSetting('slackIntegration')} label="Slack Integration" description="Post alerts to Slack channels" />
              </div>

              <h3 className="text-sm font-semibold text-white mb-3 flex items-center gap-2"><Bell size={14} className="text-amber-400" /> Alert Levels</h3>
              <div className="space-y-1">
                <Toggle enabled={settings.criticalAlerts} onToggle={() => toggleSetting('criticalAlerts')} label="Critical Alerts" description="Receive notifications for critical severity alerts" />
                <Toggle enabled={settings.highAlerts} onToggle={() => toggleSetting('highAlerts')} label="High Alerts" description="Receive notifications for high severity alerts" />
                <Toggle enabled={settings.mediumAlerts} onToggle={() => toggleSetting('mediumAlerts')} label="Medium Alerts" description="Receive notifications for medium severity alerts" />
                <Toggle enabled={settings.lowAlerts} onToggle={() => toggleSetting('lowAlerts')} label="Low Alerts" description="Receive notifications for low severity alerts" />
              </div>
            </div>
          )}

          {activeTab === 'security' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">Security Settings</h2>
              <p className="text-xs text-gray-500 mb-6">Configure platform security controls</p>

              <div className="space-y-1 mb-6">
                <Toggle enabled={settings.twoFactorAuth} onToggle={() => toggleSetting('twoFactorAuth')} label="Two-Factor Authentication" description="Require 2FA for all user logins" />
                <Toggle enabled={settings.ipWhitelist} onToggle={() => toggleSetting('ipWhitelist')} label="IP Whitelist" description="Restrict access to whitelisted IP addresses" />
                <Toggle enabled={settings.sessionTimeout} onToggle={() => toggleSetting('sessionTimeout')} label="Session Timeout" description="Auto-logout after 30 minutes of inactivity" />
                <Toggle enabled={settings.auditLogging} onToggle={() => toggleSetting('auditLogging')} label="Audit Logging" description="Log all user actions for compliance" />
                <Toggle enabled={settings.encryptionAtRest} onToggle={() => toggleSetting('encryptionAtRest')} label="Encryption at Rest" description="Encrypt all stored data using AES-256" />
                <Toggle enabled={settings.apiRateLimit} onToggle={() => toggleSetting('apiRateLimit')} label="API Rate Limiting" description="Limit API requests to prevent abuse" />
              </div>

              <div className="p-4 rounded-lg bg-emerald-500/5 border border-emerald-500/15">
                <div className="flex items-center gap-2 mb-2">
                  <CheckCircle2 size={14} className="text-emerald-400" />
                  <span className="text-sm font-medium text-emerald-400">Security Score: 94/100</span>
                </div>
                <p className="text-xs text-gray-500">Your security configuration meets industry best practices. Enable IP Whitelist for maximum protection.</p>
              </div>
            </div>
          )}

          {activeTab === 'integrations' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">Integrations</h2>
              <p className="text-xs text-gray-500 mb-6">Manage security tool integrations</p>

              <div className="space-y-3">
                {[
                  { key: 'crowdstrike' as const, name: 'CrowdStrike Falcon', type: 'EDR', status: settings.crowdstrike, icon: <Shield size={16} /> },
                  { key: 'splunk' as const, name: 'Splunk Enterprise', type: 'SIEM', status: settings.splunk, icon: <Database size={16} /> },
                  { key: 'sentinel' as const, name: 'Microsoft Sentinel', type: 'SIEM/SOAR', status: settings.sentinel, icon: <Cloud size={16} /> },
                  { key: 'cloudflare' as const, name: 'Cloudflare WAF', type: 'WAF', status: settings.cloudflare, icon: <Globe size={16} /> },
                  { key: 'paloAlto' as const, name: 'Palo Alto Cortex', type: 'XDR', status: settings.paloAlto, icon: <Lock size={16} /> },
                ].map((integration) => (
                  <div key={integration.key} className="flex items-center justify-between p-4 rounded-lg bg-[#0a0e1a]/50 border border-gray-800/30">
                    <div className="flex items-center gap-3">
                      <div className={cn(
                        'p-2.5 rounded-lg',
                        integration.status ? 'bg-cyan-500/10 text-cyan-400 border border-cyan-500/20' : 'bg-gray-800/50 text-gray-600 border border-gray-700/30'
                      )}>
                        {integration.icon}
                      </div>
                      <div>
                        <p className="text-sm font-medium text-white">{integration.name}</p>
                        <p className="text-xs text-gray-500">{integration.type}</p>
                      </div>
                    </div>
                    <div className="flex items-center gap-3">
                      <span className={cn(
                        'text-[10px] px-2 py-0.5 rounded-full font-medium',
                        integration.status ? 'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20' : 'bg-gray-700/50 text-gray-500 border border-gray-600/30'
                      )}>
                        {integration.status ? 'Connected' : 'Disconnected'}
                      </span>
                      <button onClick={() => toggleSetting(integration.key)}>
                        {integration.status ? (
                          <ToggleRight size={24} className="text-cyan-400" />
                        ) : (
                          <ToggleLeft size={24} className="text-gray-600" />
                        )}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {activeTab === 'ai-engine' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">AI Engine Configuration</h2>
              <p className="text-xs text-gray-500 mb-6">Configure AI-powered threat detection and response</p>

              <div className="grid grid-cols-3 gap-4 mb-6">
                <div className="p-4 rounded-lg bg-violet-500/5 border border-violet-500/15 text-center">
                  <Zap size={20} className="text-violet-400 mx-auto mb-2" />
                  <div className="text-lg font-bold text-white">94.7%</div>
                  <div className="text-[10px] text-gray-500 uppercase tracking-wider">Accuracy</div>
                </div>
                <div className="p-4 rounded-lg bg-cyan-500/5 border border-cyan-500/15 text-center">
                  <Smartphone size={20} className="text-cyan-400 mx-auto mb-2" />
                  <div className="text-lg font-bold text-white">2.1s</div>
                  <div className="text-[10px] text-gray-500 uppercase tracking-wider">Avg Latency</div>
                </div>
                <div className="p-4 rounded-lg bg-emerald-500/5 border border-emerald-500/15 text-center">
                  <Users size={20} className="text-emerald-400 mx-auto mb-2" />
                  <div className="text-lg font-bold text-white">15.8K</div>
                  <div className="text-[10px] text-gray-500 uppercase tracking-wider">Analyzed</div>
                </div>
              </div>

              <div className="space-y-1">
                <Toggle enabled={settings.autoAnalysis} onToggle={() => toggleSetting('autoAnalysis')} label="Auto Analysis" description="Automatically analyze all incoming alerts with AI" />
                <Toggle enabled={settings.autoContainment} onToggle={() => toggleSetting('autoContainment')} label="Auto Containment" description="Automatically contain critical threats (requires approval)" />
                <Toggle enabled={settings.autoRemediation} onToggle={() => toggleSetting('autoRemediation')} label="Auto Remediation" description="Automatically remediate known threat patterns" />
                <Toggle enabled={settings.threatHunting} onToggle={() => toggleSetting('threatHunting')} label="Proactive Threat Hunting" description="AI-driven proactive threat hunting across all data sources" />
                <Toggle enabled={settings.anomalyDetection} onToggle={() => toggleSetting('anomalyDetection')} label="Anomaly Detection" description="ML-based behavioral anomaly detection" />
              </div>

              <div className="mt-6 space-y-3">
                <h3 className="text-sm font-semibold text-white">Model Configuration</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Detection Sensitivity</label>
                    <select className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50 appearance-none">
                      <option>High (More alerts, fewer misses)</option>
                      <option>Medium (Balanced)</option>
                      <option>Low (Fewer alerts, more precise)</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Model Version</label>
                    <select className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50 appearance-none">
                      <option>v3.2 (Latest)</option>
                      <option>v3.1 (Stable)</option>
                      <option>v3.0 (Legacy)</option>
                    </select>
                  </div>
                </div>
              </div>
            </div>
          )}

          {activeTab === 'mcp' && (
            <div>
              <h2 className="text-lg font-bold text-white mb-1">MCP Configuration</h2>
              <p className="text-xs text-gray-500 mb-6">Configure Model Context Protocol tool settings</p>

              <div className="space-y-1 mb-6">
                <Toggle enabled={settings.mcpAutoLaunch} onToggle={() => toggleSetting('mcpAutoLaunch')} label="Auto Launch MCPs" description="Automatically launch recommended MCPs for critical alerts" />
                <Toggle enabled={settings.mcpParallelExec} onToggle={() => toggleSetting('mcpParallelExec')} label="Parallel Execution" description="Execute multiple MCP tools simultaneously" />
                <Toggle enabled={settings.mcpLogging} onToggle={() => toggleSetting('mcpLogging')} label="Detailed Logging" description="Enable verbose logging for all MCP executions" />
                <Toggle enabled={settings.mcpApproval} onToggle={() => toggleSetting('mcpApproval')} label="Approval Required" description="Require human approval for destructive MCP actions" />
              </div>

              <div className="space-y-4">
                <h3 className="text-sm font-semibold text-white">Execution Limits</h3>
                <div className="grid grid-cols-2 gap-4">
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Max Concurrent Tools</label>
                    <input
                      type="number"
                      defaultValue={5}
                      className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50"
                    />
                  </div>
                  <div>
                    <label className="text-xs text-gray-500 mb-1 block">Timeout (seconds)</label>
                    <input
                      type="number"
                      defaultValue={300}
                      className="w-full px-3 py-2 rounded-lg bg-[#0a0e1a] border border-gray-800/50 text-sm text-gray-200 focus:outline-none focus:border-cyan-500/50"
                    />
                  </div>
                </div>
              </div>
            </div>
          )}

          {/* Save Button */}
          <div className="mt-8 flex justify-end">
            <button className="flex items-center gap-2 px-6 py-2.5 rounded-lg bg-gradient-to-r from-cyan-600 to-blue-600 text-sm font-semibold text-white shadow-lg shadow-cyan-500/25 hover:shadow-cyan-500/40 transition-all">
              <CheckCircle2 size={14} />
              Save Changes
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
