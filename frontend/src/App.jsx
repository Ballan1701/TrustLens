import React, { useState } from 'react';
import Sidebar from './components/Sidebar';
import Header from './components/Header';
import DashboardPage from './pages/DashboardPage';
import WebsiteInvestigationPage from './pages/WebsiteInvestigationPage';
import ComplaintAnalysisPage from './pages/ComplaintAnalysisPage';
import ThreatIntelligencePage from './pages/ThreatIntelligencePage';
import IndicatorCorrelationPage from './pages/IndicatorCorrelationPage';
import InvestigationReportsPage from './pages/InvestigationReportsPage';
import SettingsPage from './pages/SettingsPage';

export default function App() {
  const [activePage, setActivePage] = useState('dashboard');
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [selectedInvestigationId, setSelectedInvestigationId] = useState(null);
  const [pendingQuickUrl, setPendingQuickUrl] = useState('');

  const handleInspectInvestigation = (id, targetPage = 'investigate') => {
    setSelectedInvestigationId(id);
    setPendingQuickUrl('');
    setActivePage(targetPage);
  };

  const handleQuickScanFromDashboard = (url) => {
    setPendingQuickUrl(url);
    setSelectedInvestigationId(null);
    setActivePage('investigate');
  };

  return (
    <div className="min-h-screen flex bg-slate-100 dark:bg-[#060D1A] text-slate-900 dark:text-slate-100 transition-colors">
      <Sidebar
        activePage={activePage}
        onNavigate={(page) => {
          setActivePage(page);
        }}
        open={sidebarOpen}
        onClose={() => setSidebarOpen(false)}
      />

      <div className="flex-1 flex flex-col min-w-0">
        <Header
          activePage={activePage}
          onOpenMenu={() => setSidebarOpen(true)}
          onQuickInvestigate={() => setActivePage('investigate')}
        />

        <main className="flex-1 p-4 sm:p-6 max-w-[1440px] w-full mx-auto">
          {activePage === 'dashboard' && (
            <DashboardPage
              onInspectInvestigation={(id) => handleInspectInvestigation(id, 'investigate')}
              onQuickScan={handleQuickScanFromDashboard}
              onNavigate={(page) => setActivePage(page)}
            />
          )}
          {activePage === 'investigate' && (
            <WebsiteInvestigationPage
              initialInvestigationId={selectedInvestigationId}
              initialQuickUrl={pendingQuickUrl}
              onConsumeQuickUrl={() => setPendingQuickUrl('')}
            />
          )}
          {activePage === 'complaints' && (
            <ComplaintAnalysisPage onNavigate={(page) => setActivePage(page)} />
          )}
          {activePage === 'intelligence' && (
            <ThreatIntelligencePage onNavigateCorrelation={() => setActivePage('correlation')} />
          )}
          {activePage === 'correlation' && (
            <IndicatorCorrelationPage
              onInspectDomain={(invId) => handleInspectInvestigation(invId, 'investigate')}
            />
          )}
          {activePage === 'reports' && (
            <InvestigationReportsPage initialInvestigationId={selectedInvestigationId} />
          )}
          {activePage === 'settings' && <SettingsPage />}
        </main>
      </div>
    </div>
  );
}
