import React, { useEffect, useState } from 'react';
import {
  Globe,
  ShieldAlert,
  Crosshair,
  FileSpreadsheet,
  ArrowUpRight,
  Activity,
  AlertOctagon,
  Loader2,
  Search,
  Sparkles,
  ShieldCheck,
} from 'lucide-react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  Tooltip,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
} from 'recharts';
import { api } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';
import StatusPill from '../components/StatusPill';
import { useTheme } from '../context/ThemeContext';

export default function DashboardPage({ onInspectInvestigation, onQuickScan, onNavigate }) {
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [quickUrl, setQuickUrl] = useState('');
  const { theme } = useTheme();

  const isDark = theme === 'dark';

  useEffect(() => {
    let active = true;
    api
      .getDashboardSummary()
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => {
        if (active) setError(err.message);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  if (loading) {
    return (
      <div className="flex items-center justify-center h-80 text-slate-500 dark:text-slate-400 gap-2">
        <Loader2 className="w-5 h-5 animate-spin text-blue-500" />
        <span className="text-sm">Loading SOC intelligence telemetry...</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="soc-card p-6 border-rose-500/40 text-rose-600 dark:text-rose-300 text-sm">
        Failed to load dashboard telemetry: {error}
      </div>
    );
  }

  const kpis = [
    {
      label: 'Total Websites Analysed',
      value: data.kpis.totalWebsites,
      icon: Globe,
      accent: 'text-blue-600 dark:text-blue-400 bg-blue-50 dark:bg-blue-500/15 border-blue-200 dark:border-blue-500/30',
      sub: 'Passive domain & URL dossiers',
    },
    {
      label: 'Suspicious Websites Detected',
      value: data.kpis.suspiciousWebsites,
      icon: ShieldAlert,
      accent: 'text-rose-600 dark:text-rose-400 bg-rose-50 dark:bg-rose-500/15 border-rose-200 dark:border-rose-500/30',
      sub: 'Medium & High Risk classifications',
    },
    {
      label: 'Malicious Indicators Identified',
      value: data.kpis.maliciousIndicators,
      icon: Crosshair,
      accent: 'text-amber-600 dark:text-amber-400 bg-amber-50 dark:bg-amber-500/15 border-amber-200 dark:border-amber-500/30',
      sub: 'Unique domains, UPIs, phones & IPs',
    },
    {
      label: 'Complaints Analysed',
      value: data.kpis.totalComplaints,
      icon: FileSpreadsheet,
      accent: 'text-cyan-600 dark:text-cyan-400 bg-cyan-50 dark:bg-cyan-500/15 border-cyan-200 dark:border-cyan-500/30',
      sub: 'Correlated cybercrime reports',
    },
  ];

  const tooltipStyle = {
    backgroundColor: isDark ? '#0B1528' : '#FFFFFF',
    borderColor: isDark ? '#2B4A78' : '#CBD5E1',
    borderRadius: '10px',
    fontSize: '12px',
    color: isDark ? '#F8FAFC' : '#0F172A',
    boxShadow: '0 10px 25px -5px rgba(0, 0, 0, 0.35)',
  };

  const tooltipItemStyle = {
    color: isDark ? '#F8FAFC' : '#0F172A',
    fontWeight: 600,
  };

  const tooltipLabelStyle = {
    color: isDark ? '#93C5FD' : '#1E3A8A',
    fontWeight: 600,
    marginBottom: '2px',
  };

  return (
    <div className="space-y-6">
      {/* Hero Quick Cyber-Patrol Banner */}
      <div className="soc-card p-5 sm:p-6 relative overflow-hidden bg-gradient-to-r from-blue-600/10 via-cyan-500/5 to-transparent dark:from-blue-600/20 dark:via-[#0B1528] dark:to-[#0B1528]">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
          <div className="space-y-1.5 max-w-xl">
            <div className="inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-full text-[11px] font-semibold bg-blue-100 dark:bg-blue-500/20 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30">
              <Sparkles className="w-3 h-3" />
              Active Cyber Patrolling Assistant
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-slate-900 dark:text-white">
              See the Risk. Verify the Trust.
            </h2>
            <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">
              Launch a passive RDAP, DNS, TLS, HTTP & threat intelligence investigation directly or explore correlated fraud rings across cybercrime complaints.
            </p>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (quickUrl.trim() && onQuickScan) onQuickScan(quickUrl.trim());
            }}
            className="flex flex-col sm:flex-row gap-2.5 w-full lg:w-auto lg:min-w-[440px]"
          >
            <div className="relative flex-1">
              <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={quickUrl}
                onChange={(e) => setQuickUrl(e.target.value)}
                placeholder="Paste URL or domain to investigate..."
                className="soc-input w-full pl-9 pr-3 py-2.5 text-xs sm:text-sm"
              />
            </div>
            <button
              type="submit"
              disabled={!quickUrl.trim()}
              className="px-4 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs sm:text-sm font-semibold shadow-md shadow-blue-600/20 transition-colors inline-flex items-center justify-center gap-1.5 shrink-0"
            >
              <ShieldCheck className="w-4 h-4" />
              <span>Investigate</span>
            </button>
          </form>
        </div>
      </div>

      {/* KPI Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        {kpis.map((kpi) => {
          const Icon = kpi.icon;
          return (
            <div
              key={kpi.label}
              className="soc-card p-5 flex items-start justify-between gap-3 hover:border-blue-400/60 dark:hover:border-blue-500/40 transition-all"
            >
              <div>
                <p className="text-xs font-medium text-slate-500 dark:text-slate-400">{kpi.label}</p>
                <p className="mt-2 text-3xl font-bold font-mono text-slate-900 dark:text-white">{kpi.value}</p>
                <p className="mt-1 text-[11px] text-slate-500 dark:text-slate-400">{kpi.sub}</p>
              </div>
              <div className={`p-2.5 rounded-xl border ${kpi.accent}`}>
                <Icon className="w-5 h-5" />
              </div>
            </div>
          );
        })}
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        {/* Threat Severity Distribution */}
        <div className="soc-card p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">Threat Severity Distribution</h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Investigations grouped by explainable risk classification
              </p>
            </div>
          </div>
          <div className="h-64 flex flex-col sm:flex-row items-center">
            <div className="w-full sm:w-2/3 h-56">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart>
                  <Pie
                    data={data.severityDistribution}
                    dataKey="value"
                    nameKey="name"
                    cx="50%"
                    cy="50%"
                    innerRadius={52}
                    outerRadius={82}
                    paddingAngle={4}
                  >
                    {data.severityDistribution.map((entry) => (
                      <Cell
                        key={entry.name}
                        fill={entry.color}
                        stroke={isDark ? '#0B1528' : '#FFFFFF'}
                        strokeWidth={2}
                      />
                    ))}
                  </Pie>
                  <Tooltip
                    contentStyle={tooltipStyle}
                    itemStyle={tooltipItemStyle}
                    labelStyle={tooltipLabelStyle}
                  />
                </PieChart>
              </ResponsiveContainer>
            </div>
            <div className="w-full sm:w-1/3 space-y-2.5 pl-2">
              {data.severityDistribution.map((item) => (
                <div key={item.name} className="flex items-center justify-between text-xs">
                  <div className="flex items-center gap-2 text-slate-700 dark:text-slate-300">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: item.color }} />
                    <span>{item.name}</span>
                  </div>
                  <span className="font-mono font-semibold text-slate-900 dark:text-white">{item.value}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Indicator Breakdown Chart */}
        <div className="soc-card p-5">
          <div className="flex items-center justify-between mb-4">
            <div>
              <h2 className="text-sm font-semibold text-slate-900 dark:text-white">
                Extracted Threat Indicators by Type
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Unique entities indexed across complaints & passive scans
              </p>
            </div>
            <button
              onClick={() => onNavigate('correlation')}
              className="text-xs text-blue-600 dark:text-cyan-400 hover:underline inline-flex items-center gap-1 font-medium"
            >
              Correlation Graph <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          </div>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.indicatorBreakdown} margin={{ top: 10, right: 16, left: -15, bottom: 5 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={isDark ? '#162744' : '#E2E8F0'} vertical={false} />
                <XAxis
                  dataKey="type"
                  tick={{ fill: isDark ? '#CBD5E1' : '#334155', fontSize: 11 }}
                  axisLine={{ stroke: isDark ? '#1E3252' : '#CBD5E1' }}
                  tickLine={{ stroke: isDark ? '#1E3252' : '#CBD5E1' }}
                  tickFormatter={(v) => String(v).toUpperCase()}
                />
                <YAxis
                  tick={{ fill: isDark ? '#CBD5E1' : '#334155', fontSize: 11 }}
                  axisLine={{ stroke: isDark ? '#1E3252' : '#CBD5E1' }}
                  tickLine={{ stroke: isDark ? '#1E3252' : '#CBD5E1' }}
                  allowDecimals={false}
                />
                <Tooltip
                  contentStyle={tooltipStyle}
                  itemStyle={tooltipItemStyle}
                  labelStyle={tooltipLabelStyle}
                  cursor={{ fill: isDark ? 'rgba(59, 130, 246, 0.14)' : 'rgba(37, 99, 235, 0.08)' }}
                />
                <Bar dataKey="count" fill={isDark ? '#3B82F6' : '#2563EB'} radius={[6, 6, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* High-Risk Domains & Recent Activity */}
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
        {/* High-Risk Domains List */}
        <div className="soc-card p-5 xl:col-span-2">
          <div className="flex items-center justify-between mb-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <AlertOctagon className="w-4 h-4 text-rose-500" />
              High & Medium Risk Domains Queue
            </h2>
            <button
              onClick={() => onNavigate('investigate')}
              className="text-xs text-blue-600 dark:text-blue-400 hover:underline font-medium"
            >
              + New Website Scan
            </button>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1A2D4D] text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="pb-2.5 pr-3">Domain</th>
                  <th className="pb-2.5 pr-3">Classification</th>
                  <th className="pb-2.5 pr-3">Complaints</th>
                  <th className="pb-2.5 pr-3">Source</th>
                  <th className="pb-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#142542] text-xs">
                {data.highRiskDomains.map((item) => (
                  <tr key={item.id} className="hover:bg-slate-50 dark:hover:bg-[#0F1E38]/70 transition-colors">
                    <td className="py-3 pr-3">
                      <div className="font-mono font-semibold text-slate-900 dark:text-white">{item.domain}</div>
                      <div className="text-[11px] text-slate-500">{item.id}</div>
                    </td>
                    <td className="py-3 pr-3">
                      <RiskBadge level={item.risk_level} score={item.risk_score} />
                    </td>
                    <td className="py-3 pr-3 font-mono text-slate-700 dark:text-slate-300">
                      {item.matchedComplaintsCount} match(es)
                    </td>
                    <td className="py-3 pr-3">
                      <StatusPill status={item.is_sample ? 'sample' : 'live'} />
                    </td>
                    <td className="py-3 text-right">
                      <button
                        onClick={() => onInspectInvestigation(item.id)}
                        className="px-2.5 py-1 rounded-md bg-blue-50 dark:bg-blue-600/20 hover:bg-blue-100 dark:hover:bg-blue-600/35 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-500/30 font-medium transition-colors"
                      >
                        Inspect
                      </button>
                    </td>
                  </tr>
                ))}
                {data.highRiskDomains.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-500 dark:text-slate-400">
                      No medium or high-risk domains flagged yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Recent Investigation Activities */}
        <div className="soc-card p-5">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-4">
            <Activity className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
            Recent Investigation Activity
          </h2>
          <div className="space-y-3">
            {data.recentActivities.map((act) => (
              <div key={act.id} className="soc-subcard p-3 space-y-1">
                <div className="flex items-center justify-between gap-2">
                  <span
                    className={`text-[10px] font-semibold uppercase tracking-wider px-1.5 py-0.5 rounded ${
                      act.severity === 'high'
                        ? 'bg-rose-100 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300'
                        : act.severity === 'medium'
                        ? 'bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300'
                        : 'bg-blue-100 dark:bg-blue-500/15 text-blue-700 dark:text-blue-300'
                    }`}
                  >
                    {act.action_type}
                  </span>
                  <span className="text-[10px] text-slate-500">
                    {new Date(act.created_at).toLocaleString()}
                  </span>
                </div>
                <p className="text-xs font-mono text-blue-700 dark:text-cyan-300 truncate">{act.target}</p>
                <p className="text-[11px] text-slate-600 dark:text-slate-300 leading-relaxed">{act.summary}</p>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
}
