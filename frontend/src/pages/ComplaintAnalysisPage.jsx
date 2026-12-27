import React, { useEffect, useState, useRef } from 'react';
import {
  FileSpreadsheet,
  Search,
  Download,
  Loader2,
  CheckCircle2,
  AlertCircle,
  Info,
  Sparkles,
  ArrowDown,
  Network,
  ShieldAlert,
  Globe,
} from 'lucide-react';
import { api } from '../api/client';
import StatusPill from '../components/StatusPill';
import FileUploadDropzone from '../components/FileUploadDropzone';

const INDICATOR_TYPES = [
  { value: 'all', label: 'All Types' },
  { value: 'url', label: 'URLs' },
  { value: 'domain', label: 'Domains' },
  { value: 'phone', label: 'Phone Numbers' },
  { value: 'email', label: 'Emails' },
  { value: 'upi', label: 'UPI IDs' },
  { value: 'ip', label: 'IP Addresses' },
  { value: 'social', label: 'Social Handles' },
];

export default function ComplaintAnalysisPage({ onNavigate }) {
  const [complaints, setComplaints] = useState([]);
  const [indicators, setIndicators] = useState([]);
  const [uploadedFiles, setUploadedFiles] = useState([]);
  const [search, setSearch] = useState('');
  const [typeFilter, setTypeFilter] = useState('all');
  const [loading, setLoading] = useState(true);
  const [uploadMsg, setUploadMsg] = useState('');
  const [error, setError] = useState('');
  const indicatorsRef = useRef(null);

  // Quick narrative extractor state
  const [narrativeText, setNarrativeText] = useState(
    'Victim received SMS to update KYC at https://sbi-kyc[.]top/verify and called +91-9820411892. Transfer asked to verifydesk88@ybl via Telegram @fast_kyc_assist.'
  );
  const [extracting, setExtracting] = useState(false);
  const [extractResult, setExtractResult] = useState(null);

  const fetchData = async (q = search, t = typeFilter) => {
    setLoading(true);
    try {
      const res = await api.getComplaints({ search: q, type: t });
      setComplaints(res.complaints || []);
      setIndicators(res.extractedIndicators || []);
      setUploadedFiles(res.uploadedFiles || []);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    fetchData();
  }, [typeFilter]);

  const handleSearchSubmit = (e) => {
    e.preventDefault();
    fetchData(search, typeFilter);
  };

  const handleDropzoneUpload = async (file) => {
    setUploadMsg('');
    setError('');
    const res = await api.uploadComplaintsFile(file);
    if (res.importedCount > 0) {
      setUploadMsg(
        `Processed "${file.name}": imported ${res.importedCount} complaint(s) and extracted ${res.extractedIndicatorCount} indicator(s) (${res.extractionMethod}).`
      );
    } else {
      setUploadMsg(res.message || `Uploaded "${file.name}" as hashed evidence.`);
    }
    await fetchData(search, typeFilter);
    return res;
  };

  const handleExtractText = async (e) => {
    e.preventDefault();
    if (!narrativeText.trim()) return;
    setExtracting(true);
    setError('');
    try {
      const res = await api.extractComplaintText(narrativeText.trim());
      setExtractResult(res);
    } catch (err) {
      setError(err.message);
    } finally {
      setExtracting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Live AI + Regex Narrative Extractor */}
      <div className="soc-card p-5 sm:p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
              Instant Complaint Text Extractor (Regex Indicator Extractor)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Fast deterministic extraction for cybercrime narratives, SMS, and WhatsApp messages (normalizes defanged <code>[.]</code> links).
            </p>
          </div>
        </div>

        <form onSubmit={handleExtractText} className="space-y-3">
          <textarea
            rows={3}
            value={narrativeText}
            onChange={(e) => setNarrativeText(e.target.value)}
            placeholder="Paste raw cybercrime complaint description, SMS, or WhatsApp message..."
            className="soc-input w-full p-3 text-xs"
          />
          <div className="flex items-center justify-between gap-3">
            <span className="text-[11px] text-slate-500 dark:text-slate-400">
              Extracts URLs, domains (including defanged [.] links), phones, emails, UPIs, IPs & social handles.
            </span>
            <button
              type="submit"
              disabled={extracting || !narrativeText.trim()}
              className="px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold inline-flex items-center gap-2 shrink-0"
            >
              {extracting ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Sparkles className="w-3.5 h-3.5" />}
              <span>{extracting ? 'Extracting...' : 'Extract Indicators'}</span>
            </button>
          </div>
        </form>

        {extractResult && (
          <div className="mt-4 space-y-3 pt-3 border-t border-slate-200 dark:border-[#1A2D4D]">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <StatusPill status="live" label="Regex Extractor" />
              </div>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {extractResult.indicators.length} indicator(s) extracted
              </span>
            </div>

            <div className="flex flex-wrap gap-2">
              {extractResult.indicators.map((ind, i) => (
                <div
                  key={`${ind.type}-${ind.normalized}-${i}`}
                  className="soc-subcard px-2.5 py-1.5 flex items-center gap-2 text-xs"
                >
                  <span className="font-mono text-[10px] uppercase px-1.5 py-0.5 rounded bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-cyan-300">
                    {ind.type}
                  </span>
                  <span className="font-mono text-slate-900 dark:text-white">{ind.value}</span>
                  {ind.source && (
                    <span className="text-[10px] text-slate-400">({ind.source})</span>
                  )}
                </div>
              ))}
            </div>
          </div>
        )}
      </div>

      {/* Upload Card */}
      <div className="soc-card p-5 sm:p-6 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <FileSpreadsheet className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
              Upload Cybercrime Complaints &amp; Evidence (CSV / XLSX / PDF / PNG / JPG / TXT)
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Bulk-ingests NCRP complaint sheets (including &ldquo;Crime Additional Information&rdquo;) and stores SHA-256 hashed evidence under <code>backend/evidence/uploads/</code>.
            </p>
          </div>
          <a
            href={api.getSampleCsvUrl()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-xs font-medium text-slate-700 dark:text-slate-200 transition-colors shrink-0 self-start"
          >
            <Download className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
            Download Sample CSV
          </a>
        </div>

        <FileUploadDropzone
          title="Drop NCRP CSV, XLSX, PDF, PNG/JPG, or TXT file here"
          subtitle="Files are validated (max 10 MB), SHA-256 hashed, and archived under backend/evidence/uploads/."
          onUpload={handleDropzoneUpload}
          uploadedFiles={uploadedFiles}
        />

        <div className="rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/25 px-3.5 py-2.5 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
          <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          <span>
            Pre-loaded complaint records marked <strong>Illustrative Sample</strong> are synthetic prototype datasets designed to demonstrate indicator extraction and multi-case correlation.
          </span>
        </div>

        {uploadMsg && (
          <div className="p-3.5 rounded-xl bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 text-xs text-emerald-800 dark:text-emerald-200 space-y-2.5">
            <div className="flex items-center gap-2 font-medium">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-600 dark:text-emerald-400" />
              <span>{uploadMsg}</span>
            </div>
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => indicatorsRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-[11px] font-semibold transition-colors"
              >
                <ArrowDown className="w-3.5 h-3.5" />
                View Extracted Indicators
              </button>
              {onNavigate && (
                <>
                  <button
                    type="button"
                    onClick={() => onNavigate('correlation')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-[11px] font-semibold transition-colors"
                  >
                    <Network className="w-3.5 h-3.5" />
                    Open Correlation Graph
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('intelligence')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white dark:bg-[#0D1A30] hover:bg-slate-100 dark:hover:bg-[#15284A] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-[#243E6B] text-[11px] font-semibold transition-colors"
                  >
                    <ShieldAlert className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
                    Open Threat Intel
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigate('investigate')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-white dark:bg-[#0D1A30] hover:bg-slate-100 dark:hover:bg-[#15284A] text-slate-800 dark:text-slate-200 border border-slate-300 dark:border-[#243E6B] text-[11px] font-semibold transition-colors"
                  >
                    <Globe className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
                    Scan Domains
                  </button>
                </>
              )}
            </div>
          </div>
        )}
        {error && (
          <div className="p-3 rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
            <AlertCircle className="w-4 h-4 shrink-0" />
            <span>{error}</span>
          </div>
        )}
      </div>

      {/* Extracted Indicators Table */}
      <div ref={indicatorsRef} className="soc-card p-5 scroll-mt-20">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 mb-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              Extracted Threat Indicators ({indicators.length})
            </h3>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Search and filter indicators extracted from complaint logs
            </p>
          </div>

          <div className="flex flex-col sm:flex-row gap-2.5">
            <form onSubmit={handleSearchSubmit} className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
                placeholder="Search indicator, ref, region..."
                className="soc-input pl-8 pr-3 py-1.5 text-xs w-full sm:w-64"
              />
            </form>
            <select
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
              className="soc-input px-3 py-1.5 text-xs"
            >
              {INDICATOR_TYPES.map((t) => (
                <option key={t.value} value={t.value}>
                  {t.label}
                </option>
              ))}
            </select>
          </div>
        </div>

        {loading ? (
          <div className="py-10 text-center text-xs text-slate-500 dark:text-slate-400">
            Loading extracted indicators...
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-[#1A2D4D] text-[11px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
                  <th className="pb-2.5 pr-3">Type</th>
                  <th className="pb-2.5 pr-3">Extracted Value</th>
                  <th className="pb-2.5 pr-3">Source</th>
                  <th className="pb-2.5 pr-3">Complaint Ref</th>
                  <th className="pb-2.5 pr-3">Category</th>
                  <th className="pb-2.5 pr-3">Region</th>
                  <th className="pb-2.5">Dataset</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-[#142542] text-xs">
                {indicators.map((ind) => (
                  <tr key={ind.id} className="hover:bg-slate-50 dark:hover:bg-[#0F1E38]/60">
                    <td className="py-2.5 pr-3">
                      <span className="px-2 py-0.5 rounded bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30 font-mono text-[10px] uppercase">
                        {ind.indicator_type}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-900 dark:text-white break-all">{ind.value}</td>
                    <td className="py-2.5 pr-3">
                      <span
                        className={`px-2 py-0.5 rounded font-mono text-[10px] font-semibold border ${
                          ind.extraction_source === 'LLM'
                            ? 'bg-purple-50 dark:bg-purple-500/15 text-purple-700 dark:text-purple-300 border-purple-200 dark:border-purple-500/30'
                            : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700'
                        }`}
                      >
                        {ind.extraction_source || 'regex'}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-slate-700 dark:text-slate-300">
                      {ind.complaint_ref || ind.source_id}
                    </td>
                    <td className="py-2.5 pr-3 text-slate-700 dark:text-slate-300">{ind.category}</td>
                    <td className="py-2.5 pr-3 text-slate-500 dark:text-slate-400">{ind.complainant_region}</td>
                    <td className="py-2.5">
                      <StatusPill
                        status={ind.complaint_is_sample || ind.is_sample ? 'sample' : 'live'}
                        label={ind.complaint_is_sample || ind.is_sample ? 'Illustrative' : 'Uploaded'}
                      />
                    </td>
                  </tr>
                ))}
                {indicators.length === 0 && (
                  <tr>
                    <td colSpan={7} className="py-8 text-center text-slate-500 dark:text-slate-400">
                      No indicators matched your filter.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Complaint Records Overview */}
      <div className="soc-card p-5">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-white mb-3">
          Complaint Records ({complaints.length})
        </h3>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {complaints.map((c) => (
            <div key={c.id} className="soc-subcard p-3.5 space-y-1.5">
              <div className="flex items-center justify-between gap-2">
                <span className="font-mono text-xs font-semibold text-blue-700 dark:text-cyan-300">
                  {c.complaint_ref}
                </span>
                <StatusPill
                  status={c.is_sample ? 'sample' : 'live'}
                  label={c.is_sample ? 'Illustrative Sample' : 'Uploaded'}
                />
              </div>
              <div className="text-xs font-medium text-slate-900 dark:text-white">
                {c.category} — <span className="text-slate-500 dark:text-slate-400">{c.complainant_region}</span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-300 leading-relaxed">{c.summary}</p>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
