import React, { useEffect, useState } from 'react';
import { FileText, Download, Search, Loader2 } from 'lucide-react';
import { api } from '../api/client';
import { RiskBadge } from '../components/RiskBadge';
import StatusPill from '../components/StatusPill';
import InvestigationDetailView from '../components/InvestigationDetailView';

export default function InvestigationReportsPage({ initialInvestigationId }) {
  const [investigations, setInvestigations] = useState([]);
  const [selectedId, setSelectedId] = useState(initialInvestigationId || '');
  const [selectedDetail, setSelectedDetail] = useState(null);
  const [complaints, setComplaints] = useState([]);
  const [search, setSearch] = useState('');
  const [loading, setLoading] = useState(true);

  const loadList = async () => {
    setLoading(true);
    try {
      const res = await api.getInvestigations();
      const list = res.investigations || [];
      setInvestigations(list);
      if (!selectedId && list.length > 0) {
        setSelectedId(initialInvestigationId || list[0].id);
      }
    } finally {
      setLoading(false);
    }
  };

  const loadDetail = async (id) => {
    if (!id) return;
    try {
      const res = await api.getInvestigationById(id);
      setSelectedDetail(res.investigation);
      setComplaints(res.complaintDetails || []);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    loadList();
  }, []);

  useEffect(() => {
    if (initialInvestigationId) setSelectedId(initialInvestigationId);
  }, [initialInvestigationId]);

  useEffect(() => {
    if (selectedId) loadDetail(selectedId);
  }, [selectedId]);

  const filtered = investigations.filter((inv) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      inv.id.toLowerCase().includes(q) ||
      inv.domain.toLowerCase().includes(q) ||
      inv.risk_level.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      {/* Reports Directory */}
      <div className="soc-card p-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <FileText className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
              Investigation Reports Archive ({filtered.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Select any case to review verified evidence vs. AI observations and export a structured PDF report.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search report ID or domain..."
                className="soc-input pl-8 pr-3 py-1.5 text-xs w-full sm:w-56"
              />
            </div>
            <a
              href={api.getInvestigationsExportUrl('xlsx')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-50 dark:bg-emerald-500/15 hover:bg-emerald-100 dark:hover:bg-emerald-500/25 border border-emerald-200 dark:border-emerald-500/35 text-xs font-semibold text-emerald-700 dark:text-emerald-300 transition-colors"
            >
              <Download className="w-3.5 h-3.5" />
              XLSX
            </a>
            <a
              href={api.getInvestigationsExportUrl('csv')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
              CSV
            </a>
            <a
              href={api.getInvestigationsExportUrl('json')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors"
            >
              <Download className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
              JSON
            </a>
          </div>
        </div>

        {loading ? (
          <div className="py-8 flex items-center justify-center gap-2 text-xs text-slate-500 dark:text-slate-400">
            <Loader2 className="w-4 h-4 animate-spin text-blue-500" />
            Loading investigation reports...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1A2D4D] text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="pb-2.5 pr-3">Investigation ID</th>
                  <th className="pb-2.5 pr-3">Target Domain</th>
                  <th className="pb-2.5 pr-3">Risk Assessment</th>
                  <th className="pb-2.5 pr-3">Human Review</th>
                  <th className="pb-2.5 pr-3">Source</th>
                  <th className="pb-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#142542] text-xs">
                {filtered.map((inv) => {
                  const isActive = selectedId === inv.id;
                  return (
                    <tr
                      key={inv.id}
                      onClick={() => setSelectedId(inv.id)}
                      className={`cursor-pointer transition-colors ${
                        isActive ? 'bg-blue-50 dark:bg-blue-600/15' : 'hover:bg-slate-50 dark:hover:bg-[#0F1E38]/60'
                      }`}
                    >
                      <td className="py-2.5 pr-3 font-mono font-semibold text-blue-700 dark:text-cyan-300">
                        {inv.id}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-white">{inv.domain}</td>
                      <td className="py-2.5 pr-3">
                        <RiskBadge level={inv.risk_level} score={inv.risk_score} />
                      </td>
                      <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-300">{inv.review_status}</td>
                      <td className="py-2.5 pr-3">
                        <StatusPill status={inv.is_sample ? 'sample' : 'live'} />
                      </td>
                      <td className="py-2.5 text-right" onClick={(e) => e.stopPropagation()}>
                        <div className="inline-flex items-center gap-1.5">
                          <a
                            href={api.getPdfDownloadUrl(inv.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold transition-colors"
                          >
                            <Download className="w-3 h-3" />
                            PDF
                          </a>
                          <a
                            href={api.getNoticeDownloadUrl(inv.id, 'docx')}
                            title="Generate Draft Section 79(3)(b) Notice (DOCX)"
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 text-amber-800 dark:text-amber-300 border border-amber-300 dark:border-amber-500/40 text-[11px] font-semibold transition-colors"
                          >
                            79(3)(b) DOCX
                          </a>
                          <a
                            href={api.getNoticeDownloadUrl(inv.id, 'pdf')}
                            title="Generate Draft Section 79(3)(b) Notice (PDF)"
                            className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 text-amber-800 dark:text-amber-300 border border-amber-300 dark:border-amber-500/40 text-[11px] font-semibold transition-colors"
                          >
                            79(3)(b) PDF
                          </a>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Selected Report Full View */}
      {selectedDetail && (
        <InvestigationDetailView
          investigation={selectedDetail}
          complaintDetails={complaints}
          onUpdated={() => {
            loadDetail(selectedDetail.id);
            loadList();
          }}
        />
      )}
    </div>
  );
}
