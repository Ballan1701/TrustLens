import React, { useEffect, useState } from 'react';
import { ShieldAlert, Search, Loader2, Download } from 'lucide-react';
import { api } from '../api/client';
import StatusPill from '../components/StatusPill';

export default function ThreatIntelligencePage({ onNavigateCorrelation }) {
  const [iocs, setIocs] = useState([]);
  const [search, setSearch] = useState('');
  const [type, setType] = useState('all');
  const [loading, setLoading] = useState(true);

  const loadIocs = async (q = search, t = type) => {
    setLoading(true);
    try {
      const res = await api.getThreatIocs({ search: q, type: t });
      setIocs(res.iocs || []);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadIocs();
  }, [type]);

  return (
    <div className="space-y-5">
      <div className="soc-card p-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <ShieldAlert className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
              Aggregated Threat Intelligence IOCs ({iocs.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Consolidated indicators observed across live website investigations and cybercrime complaints.
            </p>
          </div>
          <div className="flex flex-wrap gap-2">
            <form
              onSubmit={(e) => {
                e.preventDefault();
                loadIocs(search, type);
              }}
              className="relative"
            >
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Filter IOC value..."
                className="soc-input pl-8 pr-3 py-1.5 text-xs"
              />
            </form>
            <select
              value={type}
              onChange={(e) => setType(e.target.value)}
              className="soc-input px-3 py-1.5 text-xs"
            >
              <option value="all">All IOC Types</option>
              <option value="domain">Domain</option>
              <option value="ip">IP Address</option>
              <option value="upi">UPI ID</option>
              <option value="phone">Phone</option>
              <option value="email">Email</option>
              <option value="social">Social</option>
              <option value="url">URL</option>
            </select>
            <a
              href={api.getIocExportUrl('csv')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
              CSV
            </a>
            <a
              href={api.getIocExportUrl('xlsx')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 hover:bg-emerald-100 dark:hover:bg-emerald-500/25 border border-emerald-200 dark:border-emerald-500/35 text-xs font-semibold text-emerald-700 dark:text-emerald-300 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              XLSX
            </a>
            <a
              href={api.getIocExportUrl('json')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
              JSON
            </a>
            <button
              onClick={onNavigateCorrelation}
              className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-xs font-semibold text-white transition-colors"
            >
              Open Correlation Graph
            </button>
          </div>
        </div>

        {loading ? (
          <div className="py-10 flex items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Loader2 className="w-4 h-4 animate-spin text-blue-500" />
            Loading IOC database...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1A2D4D] text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="pb-2.5 pr-3">IOC Type</th>
                  <th className="pb-2.5 pr-3">Indicator Value</th>
                  <th className="pb-2.5 pr-3">Recurrence</th>
                  <th className="pb-2.5 pr-3">Linked Cases</th>
                  <th className="pb-2.5 pr-3">Last Seen</th>
                  <th className="pb-2.5">Origin</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#142542] text-xs">
                {iocs.map((ioc) => (
                  <tr key={`${ioc.indicator_type}-${ioc.normalized_value}`} className="hover:bg-slate-50 dark:hover:bg-[#0F1E38]/60">
                    <td className="py-2.5 pr-3">
                      <span className="px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30 font-mono text-[10px] uppercase">
                        {ioc.indicator_type}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-white break-all">
                      {ioc.display_value}
                    </td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`font-mono font-semibold px-2 py-0.5 rounded text-[11px] ${
                          ioc.occurrence_count >= 2
                            ? 'bg-amber-100 dark:bg-amber-500/15 text-amber-800 dark:text-amber-300 border border-amber-200 dark:border-amber-500/30'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300'
                        }`}
                      >
                        {ioc.occurrence_count} case(s)
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-600 dark:text-slate-300">
                      {ioc.sources.slice(0, 3).join(', ')}
                      {ioc.sources.length > 3 ? ` +${ioc.sources.length - 3}` : ''}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">
                      {new Date(ioc.last_seen).toLocaleDateString()}
                    </td>
                    <td className="py-2.5">
                      <StatusPill
                        status={ioc.is_sample ? 'sample' : 'live'}
                        label={ioc.is_sample ? 'Illustrative' : 'Live/Uploaded'}
                      />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
