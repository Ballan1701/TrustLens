import React from 'react';
import { Menu, Search, Lock, Sun, Moon } from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

const PAGE_META = {
  dashboard: {
    title: 'SOC Intelligence Overview',
    subtitle: 'Real-time cyber patrolling metrics, severity posture, and active investigation telemetry',
  },
  investigate: {
    title: 'Website & Domain Investigation',
    subtitle: 'Passive RDAP, DNS, TLS, HTTP, Batch Scanner & Brand Lookalike Radar with explainable AI',
  },
  complaints: {
    title: 'Cybercrime Complaint Analysis',
    subtitle: 'Ingest CSV/Excel complaint logs and extract URLs, domains, phones, UPIs, IPs & social handles',
  },
  intelligence: {
    title: 'Threat Intelligence Repository',
    subtitle: 'Aggregated Indicators of Compromise (IOCs) with CSV & JSON SIEM export',
  },
  correlation: {
    title: 'Indicator Correlation Graph',
    subtitle: 'Interactive entity-link analysis exposing repeated mule accounts and shared infrastructure',
  },
  reports: {
    title: 'Investigation Reports & Evidence',
    subtitle: 'Audit-ready investigation dossiers separating verified technical facts from AI observations',
  },
  settings: {
    title: 'Platform Settings & Integrations',
    subtitle: 'Backend API key status, passive scanner health, governance policy, and demo controls',
  },
};

export default function Header({ activePage, onOpenMenu, onQuickInvestigate }) {
  const meta = PAGE_META[activePage] || PAGE_META.dashboard;
  const { theme, toggleTheme } = useTheme();

  return (
    <header className="sticky top-0 z-20 bg-white/85 dark:bg-[#071020]/90 backdrop-blur-md border-b border-slate-200 dark:border-[#1A2D4D] px-4 sm:px-6 py-3.5 flex items-center justify-between gap-4 transition-colors">
      <div className="flex items-center gap-3 min-w-0">
        <button
          onClick={onOpenMenu}
          className="lg:hidden p-2 rounded-lg bg-slate-100 dark:bg-[#0E1B33] border border-slate-200 dark:border-[#1E3252] text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white"
          aria-label="Open menu"
        >
          <Menu className="w-5 h-5" />
        </button>
        <div className="min-w-0">
          <h1 className="text-base sm:text-lg font-semibold text-slate-900 dark:text-white truncate">{meta.title}</h1>
          <p className="text-xs text-slate-500 dark:text-slate-400 truncate hidden sm:block">{meta.subtitle}</p>
        </div>
      </div>

      <div className="flex items-center gap-2.5 shrink-0">
        <span className="hidden md:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-medium bg-blue-50 dark:bg-blue-500/10 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-500/30">
          <Lock className="w-3 h-3" />
          Human-in-the-Loop Governance
        </span>

        <button
          onClick={toggleTheme}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] text-slate-700 dark:text-slate-200 border border-slate-200 dark:border-[#1E355A] transition-colors"
          title={`Switch to ${theme === 'dark' ? 'Light' : 'Dark'} Mode`}
        >
          {theme === 'dark' ? (
            <>
              <Sun className="w-3.5 h-3.5 text-amber-400" />
              <span className="hidden sm:inline">Light</span>
            </>
          ) : (
            <>
              <Moon className="w-3.5 h-3.5 text-blue-600" />
              <span className="hidden sm:inline">Dark</span>
            </>
          )}
        </button>

        {activePage !== 'investigate' && (
          <button
            onClick={onQuickInvestigate}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-semibold bg-blue-600 hover:bg-blue-500 text-white shadow-sm shadow-blue-600/25 transition-colors"
          >
            <Search className="w-3.5 h-3.5" />
            <span>Scan URL</span>
          </button>
        )}
      </div>
    </header>
  );
}
