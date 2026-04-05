import {
  LayoutDashboard,
  AlertTriangle,
  Globe,
  Settings,
  Shield,
  ChevronLeft,
  ChevronRight,
  Zap,
  Activity,
  Mail,
} from 'lucide-react';
import type { Page } from '../App';
import { cn } from '../utils/cn';

interface SidebarProps {
  currentPage: Page;
  onNavigate: (page: Page) => void;
  collapsed: boolean;
  onToggle: () => void;
}

const navItems: { page: Page; label: string; icon: React.ReactNode }[] = [
  { page: 'dashboard', label: 'Dashboard', icon: <LayoutDashboard size={20} /> },
  { page: 'alerts', label: 'Incidents', icon: <AlertTriangle size={20} /> },
  { page: 'email-security', label: 'Email Security', icon: <Mail size={20} /> },
  { page: 'threat-intel', label: 'Threat Intel', icon: <Globe size={20} /> },
  { page: 'settings', label: 'Settings', icon: <Settings size={20} /> },
];

export function Sidebar({ currentPage, onNavigate, collapsed, onToggle }: SidebarProps) {
  return (
    <div
      className={cn(
        'relative flex flex-col border-r border-gray-800/50 bg-[#0d1224] transition-all duration-300',
        collapsed ? 'w-[68px]' : 'w-[250px]'
      )}
    >
      {/* Logo */}
      <div className="flex items-center gap-3 px-4 py-5 border-b border-gray-800/50">
        <div className="flex h-10 w-10 shrink-0 items-center justify-center rounded-xl bg-gradient-to-br from-cyan-500 to-blue-600 shadow-lg shadow-cyan-500/20">
          <Shield size={22} className="text-white" />
        </div>
        {!collapsed && (
          <div className="overflow-hidden">
            <h1 className="text-lg font-bold bg-gradient-to-r from-cyan-400 to-blue-400 bg-clip-text text-transparent whitespace-nowrap">
              AI SOC
            </h1>
            <p className="text-[10px] text-gray-500 font-medium tracking-wider uppercase whitespace-nowrap">Security Operations</p>
          </div>
        )}
      </div>

      {/* Status */}
      {!collapsed && (
        <div className="mx-4 mt-4 rounded-lg bg-gradient-to-r from-emerald-500/10 to-emerald-600/5 border border-emerald-500/20 px-3 py-2">
          <div className="flex items-center gap-2">
            <div className="h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
            <span className="text-xs font-medium text-emerald-400">System Active</span>
          </div>
          <div className="flex items-center gap-1 mt-1">
            <Activity size={10} className="text-emerald-500" />
            <span className="text-[10px] text-gray-500">All sensors operational</span>
          </div>
        </div>
      )}

      {/* Nav */}
      <nav className="flex-1 mt-4 px-2 space-y-1">
        {navItems.map((item) => {
          const isActive = currentPage === item.page || 
            (item.page === 'alerts' && (currentPage === 'alert-detail' || currentPage === 'mcp-dashboard'));
          return (
            <button
              key={item.page}
              onClick={() => onNavigate(item.page)}
              className={cn(
                'flex w-full items-center gap-3 rounded-lg px-3 py-2.5 text-sm font-medium transition-all duration-200',
                isActive
                  ? 'bg-gradient-to-r from-cyan-500/15 to-blue-500/10 text-cyan-400 border border-cyan-500/20 shadow-sm shadow-cyan-500/5'
                  : 'text-gray-400 hover:bg-white/5 hover:text-gray-200'
              )}
              title={collapsed ? item.label : undefined}
            >
              <span className={cn(isActive && 'drop-shadow-[0_0_6px_rgba(34,211,238,0.5)]')}>
                {item.icon}
              </span>
              {!collapsed && <span>{item.label}</span>}
            </button>
          );
        })}
      </nav>

      {/* AI Status */}
      {!collapsed && (
        <div className="mx-4 mb-4 rounded-lg bg-gradient-to-br from-violet-500/10 to-purple-600/5 border border-violet-500/20 px-3 py-3">
          <div className="flex items-center gap-2 mb-2">
            <Zap size={14} className="text-violet-400" />
            <span className="text-xs font-semibold text-violet-300">AI Engine Status</span>
          </div>
          <div className="space-y-2">
            <div>
              <div className="flex justify-between text-[10px] mb-1">
                <span className="text-gray-500">Model Accuracy</span>
                <span className="text-violet-400">94.7%</span>
              </div>
              <div className="h-1.5 rounded-full bg-gray-800">
                <div className="h-full rounded-full bg-gradient-to-r from-violet-500 to-purple-500" style={{ width: '94.7%' }} />
              </div>
            </div>
            <div>
              <div className="flex justify-between text-[10px] mb-1">
                <span className="text-gray-500">Threats Analyzed</span>
                <span className="text-violet-400">15.8K</span>
              </div>
              <div className="h-1.5 rounded-full bg-gray-800">
                <div className="h-full rounded-full bg-gradient-to-r from-cyan-500 to-blue-500" style={{ width: '78%' }} />
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Collapse Toggle */}
      <button
        onClick={onToggle}
        className="absolute -right-3 top-20 flex h-6 w-6 items-center justify-center rounded-full bg-gray-800 border border-gray-700 hover:bg-gray-700 transition-colors z-10"
      >
        {collapsed ? <ChevronRight size={12} /> : <ChevronLeft size={12} />}
      </button>
    </div>
  );
}
