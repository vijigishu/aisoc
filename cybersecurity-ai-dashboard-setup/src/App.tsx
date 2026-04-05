import { useState } from 'react';
import { Sidebar } from './components/Sidebar';
import { AlertsPage } from './pages/AlertsPage';
import { DashboardPage } from './pages/DashboardPage';
import { AlertDetailPage } from './pages/AlertDetailPage';
import { MCPDashboard } from './pages/MCPDashboard';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { SettingsPage } from './pages/SettingsPage';
import { EmailSecurityPage } from './pages/EmailSecurityPage';
import type { Alert } from './data/mockData';

export type Page = 'dashboard' | 'alerts' | 'alert-detail' | 'mcp-dashboard' | 'threat-intel' | 'settings' | 'email-security';

export function App() {
  const [currentPage, setCurrentPage] = useState<Page>('dashboard');
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);

  const handleAlertSelect = (alert: Alert) => {
    setSelectedAlert(alert);
    setCurrentPage('alert-detail');
  };

  const handleOpenMCP = (alert: Alert) => {
    setSelectedAlert(alert);
    setCurrentPage('mcp-dashboard');
  };

  const handleNavigate = (page: Page) => {
    setCurrentPage(page);
    if (page !== 'alert-detail' && page !== 'mcp-dashboard') {
      setSelectedAlert(null);
    }
  };

  const renderPage = () => {
    switch (currentPage) {
      case 'dashboard':
        return <DashboardPage onNavigate={handleNavigate} />;
      case 'alerts':
        return <AlertsPage onAlertSelect={handleAlertSelect} onOpenMCP={handleOpenMCP} />;
      case 'alert-detail':
        return selectedAlert ? (
          <AlertDetailPage alert={selectedAlert} onBack={() => handleNavigate('alerts')} onOpenMCP={handleOpenMCP} />
        ) : (
          <AlertsPage onAlertSelect={handleAlertSelect} onOpenMCP={handleOpenMCP} />
        );
      case 'mcp-dashboard':
        return selectedAlert ? (
          <MCPDashboard alert={selectedAlert} onBack={() => handleNavigate('alerts')} />
        ) : (
          <AlertsPage onAlertSelect={handleAlertSelect} onOpenMCP={handleOpenMCP} />
        );
      case 'threat-intel':
        return <ThreatIntelPage />;
      case 'settings':
        return <SettingsPage />;
      case 'email-security':
        return <EmailSecurityPage />;
      default:
        return <DashboardPage onNavigate={handleNavigate} />;
    }
  };

  return (
    <div className="flex h-screen bg-[#0a0e1a] text-gray-100 overflow-hidden">
      <Sidebar
        currentPage={currentPage}
        onNavigate={handleNavigate}
        collapsed={sidebarCollapsed}
        onToggle={() => setSidebarCollapsed(!sidebarCollapsed)}
      />
      <main className="flex-1 overflow-y-auto">
        {renderPage()}
      </main>
    </div>
  );
}
