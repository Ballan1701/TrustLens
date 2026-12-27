import React, { useEffect, useState } from 'react';
import {
  Search,
  Shield,
  Loader2,
  AlertCircle,
  Globe,
  CheckCircle2,
  History,
  Layers,
  Radar,
} from 'lucide-react';
import { api } from '../api/client';
import InvestigationDetailView from '../components/InvestigationDetailView';
import { RiskBadge } from '../components/RiskBadge';
import StatusPill from '../components/StatusPill';

const SCAN_STAGES = [
  'Validating URL & passive safety rules...',
  'Querying DNS records & IP metadata...',
  'Fetching ICANN / RDAP domain registration...',
  'Inspecting TLS/SSL certificate & HTTP redirects...',
  'Checking VirusTotal, URLScan.io & Complaint DB...',
  'Generating explainable AI threat assessment...',
];

export default function WebsiteInvestigationPage({
  initialInvestigationId,
  initialQuickUrl = '',
  onConsumeQuickUrl,
}) {
  const [mode, setMode] = useState('single'); // 'single' | 'batch' | 'radar'
  const [urlInput, setUrlInput] = useState('');
  const [batchText, setBatchText] = useState('https://example.com\nhttps://iana.org');
  const [batchResults, setBatchResults] = useState([]);
  const [brandInput, setBrandInput] = useState('sbi');
  const [radarResults, setRadarResults] = useState(null);

  const [scanning, setScanning] = useState(false);
  const [stageIndex, setStageIndex] = useState(0);
  const [error, setError] = useState('');
  const [activeInv, setActiveInv] = useState(null);
  const [complaintDetails, setComplaintDetails] = useState([]);
  const [recentList, setRecentList] = useState([]);

  const loadList = async () => {
    try {
      const res = await api.getInvestigations();
      setRecentList(res.investigations || []);
      return res.investigations || [];
    } catch {
      return [];
    }
  };

  const loadInvestigation = async (id) => {
    try {
      setError('');
      const res = await api.getInvestigationById(id);
      setActiveInv(res.investigation);
      setComplaintDetails(res.complaintDetails || []);
    } catch (err) {
      setError(err.message);
    }
  };

  const runSingleScan = async (targetUrl) => {
    setError('');
    setScanning(true);
    setStageIndex(0);
    try {
      const res = await api.analyzeWebsite(targetUrl);
      setActiveInv(res.investigation);
      setComplaintDetails(res.complaintDetails || []);
      await loadList();
    } catch (err) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  };

  useEffect(() => {
    (async () => {
      const list = await loadList();
      if (initialQuickUrl) {
        setMode('single');
        setUrlInput(initialQuickUrl);
        if (onConsumeQuickUrl) onConsumeQuickUrl();
        await runSingleScan(initialQuickUrl);
      } else if (initialInvestigationId) {
        await loadInvestigation(initialInvestigationId);
      } else if (list.length > 0 && !activeInv) {
        await loadInvestigation(list[0].id);
      }
    })();
  }, [initialInvestigationId, initialQuickUrl]);

  useEffect(() => {
    if (!scanning) return;
    const interval = setInterval(() => {
      setStageIndex((prev) => (prev + 1) % SCAN_STAGES.length);
    }, 1100);
    return () => clearInterval(interval);
  }, [scanning]);

  const handleAnalyze = async (e) => {
    e.preventDefault();
    if (!urlInput.trim()) return;
    await runSingleScan(urlInput.trim());
  };

  const handleBatchScan = async (e) => {
    e.preventDefault();
    const urls = batchText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (!urls.length) return;
    setError('');
    setScanning(true);
    setBatchResults([]);
    try {
      const res = await api.batchAnalyzeWebsites(urls);
      setBatchResults(res.results || []);
      await loadList();
      const firstOk = (res.results || []).find((r) => r.ok && r.investigation);
      if (firstOk) {
        await loadInvestigation(firstOk.investigation.id);
      }
    } catch (err) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  };

  const handleRadarCheck = async (e) => {
    e.preventDefault();
    if (!brandInput.trim()) return;
    setError('');
    setScanning(true);
    try {
      const res = await api.runLookalikeRadar(brandInput.trim());
      setRadarResults(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setScanning(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Mode Switcher & Primary Scanner Card */}
      <div className="soc-card p-5 sm:p-6">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Globe className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
              Passive Website & Domain Investigation Engine
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Single-target inspection, multi-URL batch triage, and proactive brand lookalike DNS radar.
            </p>
          </div>
          <span className="inline-flex items-center gap-1.5 text-[11px] px-2.5 py-1 rounded-md bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30 self-start">
            <Shield className="w-3.5 h-3.5" />
            Read-Only Passive Inspection
          </span>
        </div>

        {/* Scanner Mode Tabs */}
        <div className="flex flex-wrap gap-2 mb-4">
          <button
            type="button"
            onClick={() => setMode('single')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              mode === 'single'
                ? 'bg-blue-600 text-white shadow-sm'
                : 'bg-slate-100 dark:bg-[#0E1D36] text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-[#15284A]'
            }`}
          >
            <Search className="w-3.5 h-3.5" />
            Single URL Analysis
          </button>
          <button
            type="button"
            onClick={() => setMode('batch')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              mode === 'batch'
                ? 'bg-blue-600 text-white shadow-sm'
                : 'bg-slate-100 dark:bg-[#0E1D36] text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-[#15284A]'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            Batch URL Scanner
          </button>
          <button
            type="button"
            onClick={() => setMode('radar')}
            className={`inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              mode === 'radar'
                ? 'bg-blue-600 text-white shadow-sm'
                : 'bg-slate-100 dark:bg-[#0E1D36] text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-[#15284A]'
            }`}
          >
            <Radar className="w-3.5 h-3.5" />
            Brand Lookalike Radar
          </button>
        </div>

        {/* MODE 1: Single Scan */}
        {mode === 'single' && (
          <>
            <form onSubmit={handleAnalyze} className="flex flex-col sm:flex-row gap-3">
              <div className="relative flex-1">
                <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={urlInput}
                  onChange={(e) => setUrlInput(e.target.value)}
                  placeholder="Enter suspicious URL or domain (e.g., https://example.com or portal-kyc.xyz)"
                  className="soc-input w-full pl-10 pr-4 py-3 text-sm"
                  disabled={scanning}
                />
              </div>
              <button
                type="submit"
                disabled={scanning || !urlInput.trim()}
                className="px-6 py-3 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-sm font-semibold shadow-lg shadow-blue-600/20 transition-all inline-flex items-center justify-center gap-2 shrink-0"
              >
                {scanning ? (
                  <>
                    <Loader2 className="w-4 h-4 animate-spin" />
                    <span>Scanning...</span>
                  </>
                ) : (
                  <span>Analyse Website</span>
                )}
              </button>
            </form>
            <div className="mt-3 flex flex-wrap items-center gap-2 text-xs">
              <span className="text-slate-500">Quick live test targets:</span>
              {['https://example.com', 'https://www.wikipedia.org', 'https://iana.org'].map((target) => (
                <button
                  key={target}
                  type="button"
                  onClick={() => setUrlInput(target)}
                  className="px-2.5 py-1 rounded-md bg-slate-100 dark:bg-[#0E1E38] hover:bg-slate-200 dark:hover:bg-[#162C50] text-slate-700 dark:text-slate-300 border border-slate-200 dark:border-[#1E355A] font-mono text-[11px] transition-colors"
                >
                  {target}
                </button>
              ))}
            </div>
          </>
        )}

        {/* MODE 2: Batch Scanner */}
        {mode === 'batch' && (
          <form onSubmit={handleBatchScan} className="space-y-3">
            <textarea
              rows={4}
              value={batchText}
              onChange={(e) => setBatchText(e.target.value)}
              placeholder="Paste up to 6 URLs or domains (one per line)..."
              className="soc-input w-full p-3 text-xs font-mono"
              disabled={scanning}
            />
            <div className="flex items-center justify-between gap-3">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Scans up to 6 targets passively per batch and persists every dossier.
              </span>
              <button
                type="submit"
                disabled={scanning}
                className="px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-2"
              >
                {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Layers className="w-4 h-4" />}
                <span>Run Batch Triage</span>
              </button>
            </div>

            {batchResults.length > 0 && (
              <div className="pt-3 space-y-2">
                {batchResults.map((r, i) => (
                  <div key={i} className="soc-subcard p-3 flex items-center justify-between gap-3 text-xs">
                    <span className="font-mono text-slate-800 dark:text-slate-200 truncate">{r.url}</span>
                    {r.ok ? (
                      <div className="flex items-center gap-2 shrink-0">
                        <RiskBadge level={r.investigation.risk_level} score={r.investigation.risk_score} />
                        <button
                          type="button"
                          onClick={() => loadInvestigation(r.investigation.id)}
                          className="px-2.5 py-1 rounded bg-blue-600 text-white text-[11px] font-medium"
                        >
                          Open
                        </button>
                      </div>
                    ) : (
                      <span className="text-rose-500 text-[11px]">{r.error}</span>
                    )}
                  </div>
                ))}
              </div>
            )}
          </form>
        )}

        {/* MODE 3: Brand Lookalike Radar */}
        {mode === 'radar' && (
          <div className="space-y-4">
            <form onSubmit={handleRadarCheck} className="flex flex-col sm:flex-row gap-3">
              <input
                type="text"
                value={brandInput}
                onChange={(e) => setBrandInput(e.target.value)}
                placeholder="Enter protected brand keyword (e.g., sbi, hdfc, npci, paytm, indiapost)"
                className="soc-input flex-1 px-3.5 py-2.5 text-sm"
                disabled={scanning}
              />
              <button
                type="submit"
                disabled={scanning || !brandInput.trim()}
                className="px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center justify-center gap-2 shrink-0"
              >
                {scanning ? <Loader2 className="w-4 h-4 animate-spin" /> : <Radar className="w-4 h-4" />}
                <span>Scan Lookalikes</span>
              </button>
            </form>

            {radarResults && (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-slate-200 dark:border-[#1A2D4D] text-[11px] uppercase text-slate-500 dark:text-slate-400">
                      <th className="pb-2 pr-3">Candidate Domain</th>
                      <th className="pb-2 pr-3">DNS Status</th>
                      <th className="pb-2 pr-3">Resolved IPs</th>
                      <th className="pb-2 pr-3">Complaint Hits</th>
                      <th className="pb-2 text-right">Action</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 dark:divide-[#142542]">
                    {radarResults.checks.map((chk) => (
                      <tr key={chk.domain}>
                        <td className="py-2 pr-3 font-mono font-semibold text-slate-900 dark:text-white">
                          {chk.domain}
                        </td>
                        <td className="py-2 pr-3">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] font-semibold ${
                              chk.complaintHits > 0
                                ? 'bg-rose-100 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300'
                                : chk.resolvesLive
                                ? 'bg-amber-100 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300'
                                : 'bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                            }`}
                          >
                            {chk.status}
                          </span>
                        </td>
                        <td className="py-2 pr-3 font-mono text-slate-600 dark:text-slate-300">
                          {chk.resolvedIps.join(', ') || '—'}
                        </td>
                        <td className="py-2 pr-3 font-mono">{chk.complaintHits}</td>
                        <td className="py-2 text-right">
                          <button
                            type="button"
                            onClick={() => {
                              setMode('single');
                              setUrlInput(`https://${chk.domain}`);
                              runSingleScan(`https://${chk.domain}`);
                            }}
                            className="px-2.5 py-1 rounded bg-blue-50 dark:bg-blue-600/20 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-500/30 font-medium"
                          >
                            Deep Scan
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        )}

        {/* Scanning progress indicator */}
        {scanning && mode === 'single' && (
          <div className="mt-4 p-4 rounded-xl bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/30 flex items-center gap-3">
            <Loader2 className="w-5 h-5 text-blue-600 dark:text-cyan-400 animate-spin shrink-0" />
            <div className="space-y-1 flex-1">
              <div className="text-xs font-semibold text-blue-800 dark:text-cyan-300">{SCAN_STAGES[stageIndex]}</div>
              <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-[#071020] overflow-hidden">
                <div
                  className="h-full bg-gradient-to-r from-blue-600 to-cyan-400 transition-all duration-500"
                  style={{ width: `${((stageIndex + 1) / SCAN_STAGES.length) * 100}%` }}
                />
              </div>
            </div>
          </div>
        )}

        {error && (
          <div className="mt-4 p-3.5 rounded-xl bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Recent Investigations Strip */}
      {recentList.length > 0 && (
        <div className="soc-card p-4">
          <div className="flex items-center gap-2 text-xs font-semibold text-slate-700 dark:text-slate-300 mb-3">
            <History className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            <span>Switch Active Investigation Dossier ({recentList.length})</span>
          </div>
          <div className="flex gap-2.5 overflow-x-auto pb-1">
            {recentList.map((item) => {
              const selected = activeInv?.id === item.id;
              return (
                <button
                  key={item.id}
                  onClick={() => loadInvestigation(item.id)}
                  className={`shrink-0 text-left px-3.5 py-2.5 rounded-lg border transition-all min-w-[220px] ${
                    selected
                      ? 'bg-blue-50 dark:bg-blue-600/20 border-blue-400 dark:border-blue-500/50'
                      : 'bg-slate-50 dark:bg-[#0D1A30] border-slate-200 dark:border-[#1B2E4E] hover:border-blue-400/60'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="font-mono text-[11px] text-blue-700 dark:text-cyan-300">{item.id}</span>
                    <StatusPill status={item.is_sample ? 'sample' : 'live'} label={item.is_sample ? 'Sample' : 'Live'} />
                  </div>
                  <div className="text-xs font-semibold text-slate-900 dark:text-white truncate max-w-[210px]">
                    {item.domain}
                  </div>
                  <div className="mt-1.5">
                    <RiskBadge level={item.risk_level} score={item.risk_score} />
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Full Investigation Results */}
      {activeInv ? (
        <InvestigationDetailView
          investigation={activeInv}
          complaintDetails={complaintDetails}
          onUpdated={() => {
            loadInvestigation(activeInv.id);
            loadList();
          }}
        />
      ) : (
        <div className="soc-card p-10 text-center text-sm text-slate-500 dark:text-slate-400">
          <CheckCircle2 className="w-8 h-8 text-blue-500 mx-auto mb-2 opacity-70" />
          Enter a URL above and click <strong className="text-slate-900 dark:text-white">Analyse Website</strong> to start a passive investigation.
        </div>
      )}
    </div>
  );
}
