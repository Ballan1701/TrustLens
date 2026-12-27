import React, { useState } from 'react';
import {
  LayoutDashboard,
  Globe,
  FileSpreadsheet,
  ShieldAlert,
  Network,
  FileText,
  Settings,
  ShieldCheck,
  X,
  Sun,
  Moon,
  PanelLeftClose,
  PanelLeftOpen,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

const NAV_ITEMS = [
  { id: 'dashboard', label: 'Dashboard', icon: LayoutDashboard },
  { id: 'investigate', label: 'Website Scan', icon: Globe },
  { id: 'complaints', label: 'Complaints', icon: FileSpreadsheet },
  { id: 'intelligence', label: 'Threat Intel', icon: ShieldAlert },
  { id: 'correlation', label: 'Correlation', icon: Network },
  { id: 'reports', label: 'Reports & PDF', icon: FileText },
  { id: 'settings', label: 'Settings', icon: Settings },
];

export default function Sidebar({ activePage, onNavigate, open, onClose }) {
  const { theme, toggleTheme } = useTheme();
  const [collapsed, setCollapsed] = useState(false);

  return (
    <>
      {open && (
        <div
          className="fixed inset-0 z-30 bg-slate-900/50 dark:bg-black/60 backdrop-blur-sm lg:hidden"
          onClick={onClose}
        />
      )}
      <aside
        className={`fixed inset-y-0 left-0 z-40 shrink-0 bg-white dark:bg-[#081121] border-r border-slate-200 dark:border-[#1A2D4D] flex flex-col transition-all duration-200 lg:sticky lg:top-0 lg:h-screen lg:translate-x-0 ${
          collapsed ? 'w-16' : 'w-56'
        } ${open ? 'translate-x-0' : '-translate-x-full'}`}
      >
        {/* Brand Header */}
        <div className="px-3 py-3 border-b border-slate-200 dark:border-[#1A2D4D] flex items-center justify-between gap-2">
          <div className="flex items-center gap-2.5 min-w-0">
            <div className="w-8 h-8 rounded-lg bg-gradient-to-br from-blue-600 to-cyan-400 p-[1px] shadow-sm shrink-0">
              <div className="w-full h-full rounded-[7px] bg-white dark:bg-[#0B1528] flex items-center justify-center">
                <ShieldCheck className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
              </div>
            </div>
            {!collapsed && (
              <div className="min-w-0">
                <div className="text-sm font-bold tracking-tight text-slate-900 dark:text-white truncate">
                  TrustLens <span className="text-blue-600 dark:text-cyan-400">AI</span>
                </div>
                <p className="text-[10px] text-slate-500 dark:text-slate-400 truncate">
                  See the Risk. Verify Trust.
                </p>
              </div>
            )}
          </div>

          <button
            onClick={() => setCollapsed((c) => !c)}
            className="hidden lg:inline-flex p-1 rounded-md text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#101F38]"
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpen className="w-4 h-4" /> : <PanelLeftClose className="w-4 h-4" />}
          </button>

          <button
            onClick={onClose}
            className="lg:hidden p-1 rounded-md text-slate-500 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
            aria-label="Close navigation"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Navigation Links */}
        <nav className="flex-1 px-2 py-2.5 space-y-0.5 overflow-y-auto">
          {!collapsed && (
            <div className="px-2.5 pb-1.5 text-[10px] font-semibold uppercase tracking-wider text-slate-400 dark:text-slate-500">
              Modules
            </div>
          )}
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activePage === item.id;
            return (
              <button
                key={item.id}
                title={collapsed ? item.label : undefined}
                onClick={() => {
                  onNavigate(item.id);
                  onClose();
                }}
                className={`w-full flex items-center ${
                  collapsed ? 'justify-center px-2' : 'gap-2.5 px-2.5'
                } py-2 rounded-lg text-[13px] font-medium transition-all ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-600/20 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/40'
                    : 'text-slate-600 dark:text-slate-300 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-[#101F38] border border-transparent'
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 ${
                    active ? 'text-blue-600 dark:text-cyan-400' : 'text-slate-400'
                  }`}
                />
                {!collapsed && <span className="truncate">{item.label}</span>}
              </button>
            );
          })}
        </nav>

        {/* Compact Theme & Passive Status Footer */}
        <div className="p-2.5 border-t border-slate-200 dark:border-[#1A2D4D] space-y-2">
          <button
            onClick={toggleTheme}
            title={theme === 'dark' ? 'Switch to Light Mode' : 'Switch to Dark Mode'}
            className={`w-full flex items-center ${
              collapsed ? 'justify-center px-2' : 'justify-between px-2.5'
            } py-1.5 rounded-lg bg-slate-100 dark:bg-[#0D1A30] border border-slate-200 dark:border-[#1E3252] text-[11px] font-medium text-slate-700 dark:text-slate-200 hover:border-blue-400 transition-colors`}
          >
            <span className="flex items-center gap-1.5">
              {theme === 'dark' ? (
                <Moon className="w-3.5 h-3.5 text-cyan-400" />
              ) : (
                <Sun className="w-3.5 h-3.5 text-amber-500" />
              )}
              {!collapsed && <span>{theme === 'dark' ? 'Dark Mode' : 'Light Mode'}</span>}
            </span>
          </button>

          {!collapsed && (
            <div className="flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/20 text-[11px] font-medium text-emerald-700 dark:text-emerald-300">
              <span className="w-1.5 h-1.5 rounded-full bg-emerald-500 animate-pulse shrink-0" />
              <span className="truncate">Passive Read-Only</span>
            </div>
          )}
        </div>
      </aside>
    </>
  );
}
