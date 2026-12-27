import React, { useState, useEffect } from 'react';
import {
  Download,
  ShieldAlert,
  CheckCircle2,
  AlertTriangle,
  Globe,
  Server,
  Lock,
  ExternalLink,
  FileWarning,
  BrainCircuit,
  ClipboardCheck,
  Info,
  FileJson,
  Image as ImageIcon,
  Camera,
  Loader2,
  Copy,
  Check,
  ArrowRight,
  XCircle,
  CreditCard,
  RefreshCw,
} from 'lucide-react';
import { RiskBadge, RiskScoreGauge } from './RiskBadge';
import StatusPill from './StatusPill';
import FileUploadDropzone from './FileUploadDropzone';
import { api } from '../api/client';

function InfoRow({ label, value, mono = false }) {
  const isUnavail = value === 'Data unavailable' || value === null || value === undefined || value === '';
  return (
    <div className="py-2 border-b border-slate-100 dark:border-[#162744] last:border-b-0 flex flex-col sm:flex-row sm:items-start gap-1 sm:gap-4">
      <span className="text-xs text-slate-500 dark:text-slate-400 sm:w-44 shrink-0 font-medium">{label}</span>
      <span
        className={`text-xs break-all ${
          isUnavail
            ? 'text-slate-400 dark:text-slate-500 italic'
            : mono
            ? 'font-mono text-slate-800 dark:text-slate-200'
            : 'text-slate-800 dark:text-slate-100'
        }`}
      >
        {isUnavail ? 'Data unavailable' : value}
      </span>
    </div>
  );
}

const DEFAULT_FRAUD_CATEGORIES = [
  'Phishing',
  'Fake website',
  'Impersonation',
  'Fake government',
  'Fake banking/financial',
  'Fake investment/trading',
  'Fake loan',
  'Fake job/recruitment',
  'Fake e-commerce',
  'Fake customer-care',
  'Fake service-provider',
  'Fake social-media/login',
  'Malware download',
  'Scam landing page',
  'Gambling/betting',
  'Illegal content',
  'Fraudulent payment',
  'Crypto scam',
  'Other cyber-fraud',
  'Suspicious–undetermined',
  'Benign/legitimate',
];

const DOSSIER_TABS = [
  { id: 'overview', label: 'AI Risk & Findings' },
  { id: 'forensic', label: 'Forensic Capture' },
  { id: 'payments', label: 'Payments & Red Flags' },
  { id: 'domain', label: 'Domain & DNS' },
  { id: 'security', label: 'SSL, HTTP & External APIs' },
  { id: 'complaints', label: 'Complaints & Review' },
];

export default function InvestigationDetailView({ investigation, complaintDetails = [], onUpdated }) {
  const [activeTab, setActiveTab] = useState('overview');
  const [fraudCategories, setFraudCategories] = useState(DEFAULT_FRAUD_CATEGORIES);
  const [verificationDecision, setVerificationDecision] = useState(investigation?.verification_decision || 'Pending');
  const [verifiedCategory, setVerifiedCategory] = useState(
    investigation?.verified_category || investigation?.fraud_category || 'Suspicious–undetermined'
  );
  const [confirmedFlags, setConfirmedFlags] = useState(investigation?.confirmed_flags || []);
  const [reviewStatus, setReviewStatus] = useState(investigation?.review_status || 'Pending Human Review');
  const [reviewerNotes, setReviewerNotes] = useState(investigation?.reviewer_notes || '');
  const [savingReview, setSavingReview] = useState(false);
  const [saveMessage, setSaveMessage] = useState('');
  const [screenshotError, setScreenshotError] = useState(false);
  const [capture, setCapture] = useState(investigation?.forensic_capture || null);
  const [capturing, setCapturing] = useState(false);
  const [captureError, setCaptureError] = useState('');
  const [copiedHash, setCopiedHash] = useState(false);
  const [forensicImgError, setForensicImgError] = useState(false);
  const [paymentIntel, setPaymentIntel] = useState(investigation?.payment_intelligence || null);
  const [scanningPayments, setScanningPayments] = useState(false);
  const [paymentError, setPaymentError] = useState('');
  const [savingPaymentStatus, setSavingPaymentStatus] = useState(false);
  const [evidenceUploads, setEvidenceUploads] = useState(investigation?.evidence_uploads || []);
  const [rescanLogs, setRescanLogs] = useState(investigation?.rescan_logs || []);
  const [rescanning, setRescanning] = useState(false);
  const [rescanError, setRescanError] = useState('');

  useEffect(() => {
    api
      .getFraudCategories()
      .then((res) => {
        if (Array.isArray(res.categories) && res.categories.length === 21) {
          setFraudCategories(res.categories);
        }
      })
      .catch(() => {});
  }, []);

  useEffect(() => {
    if (investigation) {
      setVerificationDecision(investigation.verification_decision || 'Pending');
      setVerifiedCategory(
        investigation.verified_category || investigation.fraud_category || 'Suspicious–undetermined'
      );
      setConfirmedFlags(Array.isArray(investigation.confirmed_flags) ? investigation.confirmed_flags : []);
      setReviewStatus(investigation.review_status || 'Pending Human Review');
      setReviewerNotes(investigation.reviewer_notes || '');
      setSaveMessage('');
      setScreenshotError(false);
      setCapture(investigation.forensic_capture || null);
      setCaptureError('');
      setForensicImgError(false);
      setCopiedHash(false);
      setPaymentIntel(investigation.payment_intelligence || null);
      setPaymentError('');
      setEvidenceUploads(Array.isArray(investigation.evidence_uploads) ? investigation.evidence_uploads : []);
      setRescanLogs(Array.isArray(investigation.rescan_logs) ? investigation.rescan_logs : []);
      setRescanError('');
    }
  }, [investigation?.id, investigation?.forensic_capture?.id, investigation?.payment_intelligence?.scanned_at]);

  if (!investigation) return null;

  const di = investigation.domain_info || {};
  const sec = investigation.security_analysis || {};
  const ext = investigation.external_apis || {};
  const ai = investigation.ai_analysis || {};

  const handleRescan = async () => {
    setRescanning(true);
    setRescanError('');
    setActiveTab('forensic');
    try {
      const res = await api.rescanInvestigation(investigation.id);
      if (res?.rescan) {
        setRescanLogs((prev) => [res.rescan, ...prev]);
      }
      if (onUpdated) onUpdated();
    } catch (err) {
      setRescanError(err.message || 'Re-scan failed.');
    } finally {
      setRescanning(false);
    }
  };

  const handleScanPayments = async () => {
    setScanningPayments(true);
    setPaymentError('');
    try {
      const res = await api.scanPaymentIntelligence(investigation.id);
      setPaymentIntel(res.payment_intelligence);
      if (onUpdated) onUpdated();
    } catch (err) {
      setPaymentError(err.message || 'Payment scan failed.');
    } finally {
      setScanningPayments(false);
    }
  };

  const handlePaymentVerificationChange = async (newStatus) => {
    if (!paymentIntel) return;
    setSavingPaymentStatus(true);
    setPaymentError('');
    try {
      await api.updatePaymentVerification(investigation.id, newStatus);
      setPaymentIntel((prev) => ({ ...prev, human_verification_status: newStatus }));
      if (onUpdated) onUpdated();
    } catch (err) {
      setPaymentError(err.message || 'Failed to update verification status.');
    } finally {
      setSavingPaymentStatus(false);
    }
  };

  const handleCaptureScreenshot = async () => {
    setCapturing(true);
    setCaptureError('');
    setForensicImgError(false);
    setActiveTab('forensic');
    try {
      const res = await api.captureForensicScreenshot(investigation.id);
      setCapture(res.capture);
      if (onUpdated) onUpdated();
    } catch (err) {
      setCaptureError(err.message || 'Forensic capture failed.');
    } finally {
      setCapturing(false);
    }
  };

  const handleCopyHash = async (hash) => {
    try {
      await navigator.clipboard.writeText(hash);
      setCopiedHash(true);
      setTimeout(() => setCopiedHash(false), 1800);
    } catch {
      // ignore
    }
  };

  const persistVerification = async (overrides = {}) => {
    setSavingReview(true);
    setSaveMessage('');
    try {
      const nextDecision = overrides.verification_decision ?? verificationDecision;
      const nextCategory = overrides.verified_category ?? verifiedCategory;
      const nextFlags = overrides.confirmed_flags ?? confirmedFlags;
      const nextNotes = overrides.reviewer_notes ?? reviewerNotes;
      const nextReviewStatus = overrides.review_status ?? reviewStatus;

      const res = await api.updateReviewStatus(investigation.id, {
        verification_decision: nextDecision,
        verified_category: nextCategory,
        confirmed_flags: nextFlags,
        reviewer_notes: nextNotes,
        review_status: nextReviewStatus,
      });

      setVerificationDecision(res.verification_decision);
      setVerifiedCategory(res.verified_category || nextCategory);
      setConfirmedFlags(res.confirmed_flags || nextFlags);
      setReviewStatus(res.review_status);
      setSaveMessage(`Verification saved (${res.verification_decision}).`);
      if (onUpdated) onUpdated();
    } catch (err) {
      setSaveMessage(err.message);
    } finally {
      setSavingReview(false);
    }
  };

  const handleSaveReview = async (e) => {
    e.preventDefault();
    await persistVerification();
  };

  const handleDecisionButton = async (decision) => {
    const nextCat =
      decision === 'Benign/False Positive' ? 'Benign/legitimate' : verifiedCategory;
    const nextStatus =
      decision === 'Benign/False Positive'
        ? 'Cleared / Benign'
        : decision === 'Requires Further Examination'
        ? 'Requires Further Examination'
        : 'Reviewed';
    setVerificationDecision(decision);
    setVerifiedCategory(nextCat);
    setReviewStatus(nextStatus);
    await persistVerification({
      verification_decision: decision,
      verified_category: nextCat,
      review_status: nextStatus,
    });
  };

  const toggleConfirmedFlag = (flagLabel) => {
    setConfirmedFlags((prev) =>
      prev.includes(flagLabel) ? prev.filter((f) => f !== flagLabel) : [...prev, flagLabel]
    );
  };

  const handleDownloadJson = () => {
    const blob = new Blob([JSON.stringify({ investigation, complaintDetails }, null, 2)], {
      type: 'application/json',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `TrustLens-Evidence-${investigation.id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-5">
      {/* Illustrative Sample Banner */}
      {investigation.is_sample && (
        <div className="rounded-xl bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 px-4 py-3 flex items-start gap-3">
          <Info className="w-4 h-4 text-amber-600 dark:text-amber-400 shrink-0 mt-0.5" />
          <div className="text-xs text-amber-900 dark:text-amber-200">
            <span className="font-semibold">Illustrative Sample Case:</span> This record is part of the prototype demonstration dataset (non-live telemetry) to show multi-case threat correlation. Submit any live URL above for real-time passive analysis.
          </div>
        </div>
      )}

      {/* Top Case Summary & Risk Score Card */}
      <div className="soc-card p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-5">
          <div className="space-y-2 min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-xs px-2.5 py-1 rounded bg-slate-100 dark:bg-[#10203A] border border-slate-200 dark:border-[#243D66] text-blue-700 dark:text-cyan-300 font-semibold">
                {investigation.id}
              </span>
              <RiskBadge level={investigation.risk_level} score={investigation.risk_score} />
              <span className="inline-flex items-center gap-1 px-2.5 py-0.5 rounded-full text-xs font-semibold bg-violet-50 dark:bg-violet-500/15 text-violet-700 dark:text-violet-300 border border-violet-200 dark:border-violet-500/35">
                {investigation.verified_category || investigation.fraud_category || 'Suspicious–undetermined'}
              </span>
              <StatusPill status={investigation.is_sample ? 'sample' : 'live'} />
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Captured {new Date(investigation.created_at).toLocaleString()}
              </span>
            </div>

            <h2 className="text-lg sm:text-xl font-bold text-slate-900 dark:text-white break-all">
              {investigation.submitted_url}
            </h2>

            <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-slate-500 dark:text-slate-400">
              <span>
                Domain: <strong className="text-slate-800 dark:text-slate-200 font-mono">{investigation.domain}</strong>
              </span>
              <span>
                Evidence SHA-256:{' '}
                <code className="text-blue-700 dark:text-cyan-300/90 font-mono">
                  {investigation.evidence_hash?.slice(0, 18)}...
                </code>
              </span>
              <span>
                Review: <strong className="text-slate-800 dark:text-slate-200">{investigation.review_status}</strong>
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-4 shrink-0">
            <RiskScoreGauge score={investigation.risk_score} level={investigation.risk_level} />
            <div className="flex flex-col gap-2">
              <button
                type="button"
                onClick={handleCaptureScreenshot}
                disabled={capturing}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white text-xs font-semibold shadow-md shadow-cyan-600/20 transition-colors"
              >
                {capturing ? <Loader2 className="w-4 h-4 animate-spin" /> : <Camera className="w-4 h-4" />}
                {capturing ? 'Capturing...' : capture?.screenshot_filename ? 'Re-capture Screenshot' : 'Capture Screenshot'}
              </button>
              <button
                type="button"
                onClick={handleRescan}
                disabled={rescanning}
                className="inline-flex items-center justify-center gap-2 px-4 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-semibold transition-colors"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
                {rescanning ? 'Checking Changes...' : 'Re-scan & Check Changes'}
              </button>
              <a
                href={api.getPdfDownloadUrl(investigation.id)}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold shadow-md shadow-blue-600/20 transition-colors"
              >
                <Download className="w-4 h-4" />
                Download PDF Report
              </a>
              <button
                type="button"
                onClick={handleDownloadJson}
                className="inline-flex items-center justify-center gap-2 px-4 py-1.5 rounded-lg bg-slate-100 dark:bg-[#0E1D36] hover:bg-slate-200 dark:hover:bg-[#152A4D] border border-slate-200 dark:border-[#1E355A] text-slate-700 dark:text-slate-200 text-xs font-medium transition-colors"
              >
                <FileJson className="w-3.5 h-3.5 text-blue-600 dark:text-cyan-400" />
                Export JSON Evidence
              </button>
              <div className="flex gap-1.5">
                <a
                  href={api.getNoticeDownloadUrl(investigation.id, 'docx')}
                  title="Draft Section 79(3)(b) IT Act Notice (DOCX)"
                  className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 border border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-300 text-[11px] font-semibold transition-colors"
                >
                  <Download className="w-3 h-3" />
                  79(3)(b) DOCX
                </a>
                <a
                  href={api.getNoticeDownloadUrl(investigation.id, 'pdf')}
                  title="Draft Section 79(3)(b) IT Act Notice (PDF)"
                  className="flex-1 inline-flex items-center justify-center gap-1 px-2.5 py-1.5 rounded-lg bg-amber-50 dark:bg-amber-500/15 hover:bg-amber-100 dark:hover:bg-amber-500/25 border border-amber-300 dark:border-amber-500/40 text-amber-800 dark:text-amber-300 text-[11px] font-semibold transition-colors"
                >
                  <Download className="w-3 h-3" />
                  79(3)(b) PDF
                </a>
              </div>
            </div>
          </div>
        </div>

        {/* AI Executive Summary */}
        <div className="mt-4 pt-4 border-t border-slate-200 dark:border-[#1A2D4D]">
          <div className="flex items-center gap-2 text-xs font-semibold text-blue-700 dark:text-cyan-300 mb-1.5">
            <BrainCircuit className="w-4 h-4" />
            <span>AI Threat Assessment Summary ({ai.modelUsed || 'TrustLens AI'})</span>
          </div>
          <p className="text-sm text-slate-700 dark:text-slate-200 leading-relaxed">{ai.executiveSummary}</p>
        </div>

        {/* Sub-Navigation Tabs */}
        <div className="mt-5 pt-3 border-t border-slate-200 dark:border-[#1A2D4D] flex flex-wrap gap-2">
          {DOSSIER_TABS.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-3.5 py-1.5 rounded-lg text-xs font-semibold transition-all ${
                  active
                    ? 'bg-blue-600 text-white shadow-sm'
                    : 'bg-slate-100 dark:bg-[#0E1B33] text-slate-600 dark:text-slate-300 hover:bg-slate-200 dark:hover:bg-[#15284A]'
                }`}
              >
                {tab.label}
                {tab.id === 'complaints' && complaintDetails.length > 0 && (
                  <span className="ml-1.5 px-1.5 py-0.2 rounded-full bg-rose-500 text-white text-[10px]">
                    {complaintDetails.length}
                  </span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* TAB 1: Overview & AI */}
      {activeTab === 'overview' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          {/* Warning Signs */}
          <div className="soc-card p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-3">
              <ShieldAlert className="w-4 h-4 text-amber-500" />
              Explainable Risk Score Factors
            </h3>
            {ai.warningSigns && ai.warningSigns.length > 0 ? (
              <div className="space-y-2.5">
                {ai.warningSigns.map((w, idx) => {
                  const isConfirmed = confirmedFlags.includes(w.factor);
                  return (
                    <div
                      key={idx}
                      className={`soc-subcard p-3 flex items-start justify-between gap-3 ${
                        isConfirmed ? 'border-emerald-400/70 dark:border-emerald-500/50' : ''
                      }`}
                    >
                      <div className="flex items-start gap-2.5">
                        <input
                          type="checkbox"
                          checked={isConfirmed}
                          onChange={() => toggleConfirmedFlag(w.factor)}
                          title="Confirm this red flag (save in Complaints & Review tab)"
                          className="mt-0.5 accent-emerald-600 cursor-pointer"
                        />
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="text-xs font-semibold text-slate-900 dark:text-white">{w.factor}</span>
                            <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-200 dark:bg-slate-800 text-slate-700 dark:text-slate-300">
                              {w.source}
                            </span>
                            {isConfirmed && (
                              <span className="text-[10px] px-1.5 py-0.5 rounded bg-emerald-100 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 font-semibold">
                                Confirmed
                              </span>
                            )}
                          </div>
                          <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{w.detail}</p>
                        </div>
                      </div>
                      <span
                        className={`shrink-0 font-mono text-xs font-bold px-2 py-1 rounded border ${
                          w.severity === 'high'
                            ? 'bg-rose-50 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-500/30'
                            : w.severity === 'medium'
                            ? 'bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border-amber-200 dark:border-amber-500/30'
                            : 'bg-slate-100 dark:bg-slate-700/60 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-600'
                        }`}
                      >
                        +{w.weight} pts
                      </span>
                    </div>
                  );
                })}
              </div>
            ) : (
              <div className="p-4 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/25 text-xs text-emerald-700 dark:text-emerald-300 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                No malicious or suspicious risk factors triggered across inspected sources.
              </div>
            )}
          </div>

          {/* Verified Findings vs AI Observations */}
          <div className="soc-card p-5 space-y-4">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-2.5">
                <CheckCircle2 className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                Verified Technical & Database Findings
              </h3>
              <ul className="space-y-1.5">
                {(ai.verifiedFindings || []).map((item, i) => (
                  <li key={i} className="text-xs text-slate-700 dark:text-slate-300 flex items-start gap-2">
                    <span className="text-emerald-600 dark:text-emerald-400 mt-0.5">•</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-[#1A2D4D]">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-2.5">
                <BrainCircuit className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
                AI-Generated Observations (Advisory Only)
              </h3>
              <ul className="space-y-1.5">
                {(ai.aiObservations || []).map((item, i) => (
                  <li key={i} className="text-xs text-slate-700 dark:text-slate-300 flex items-start gap-2">
                    <span className="text-blue-600 dark:text-cyan-400 mt-0.5">•</span>
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="pt-3 border-t border-slate-200 dark:border-[#1A2D4D]">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                Recommended Investigator Next Steps
              </h3>
              <ul className="space-y-1.5">
                {(ai.recommendedNextSteps || []).map((step, i) => (
                  <li key={i} className="text-xs text-blue-800 dark:text-blue-200 flex items-start gap-2">
                    <span className="text-blue-600 dark:text-blue-400 font-mono">{i + 1}.</span>
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Controlled Forensic Screenshot Capture */}
      {activeTab === 'forensic' && (
        <div className="space-y-5">
          <div className="soc-card p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <Camera className="w-4 h-4 text-cyan-600 dark:text-cyan-400" />
                  Controlled Screenshot & Forensic Evidence Capture
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Headless browser capture (read-only, non-GET requests blocked, no form submission or credential entry, SHA-256 integrity hash).
                </p>
              </div>
              <button
                type="button"
                onClick={handleCaptureScreenshot}
                disabled={capturing}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-60 text-white text-xs font-semibold shrink-0 transition-colors"
              >
                {capturing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Camera className="w-3.5 h-3.5" />}
                {capturing ? 'Capturing Screenshot...' : capture ? 'Re-capture Evidence' : 'Capture Screenshot'}
              </button>
            </div>

            {captureError && (
              <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3 text-xs text-rose-700 dark:text-rose-300 flex items-start gap-2">
                <XCircle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>{captureError}</span>
              </div>
            )}

            {!capture && !capturing && (
              <div className="soc-subcard p-8 text-center space-y-2">
                <ImageIcon className="w-8 h-8 text-slate-400 mx-auto" />
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  No forensic screenshot captured yet for this investigation.
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Click <strong>Capture Screenshot</strong> above to safely render the target URL, record the full redirect chain, and store a SHA-256 hashed PNG.
                </p>
              </div>
            )}

            {capture && (
              <div className="space-y-4">
                {/* Status / Failure Banner */}
                {capture.status === 'captured' ? (
                  <div className="rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 p-3 text-xs text-emerald-800 dark:text-emerald-300 flex items-center gap-2">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>
                      Forensic screenshot captured successfully (HTTP <strong>{capture.http_status ?? 'N/A'}</strong>) in{' '}
                      <strong>{capture.capture_duration_ms} ms</strong>.
                    </span>
                  </div>
                ) : capture.status === 'partial' ? (
                  <div className="rounded-lg bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/30 p-3 text-xs text-amber-900 dark:text-amber-200 flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
                    <div>
                      <span className="font-semibold">Screenshot captured — {capture.failure_category}: </span>
                      <span>{capture.failure_reason}</span>
                    </div>
                  </div>
                ) : (
                  <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3 text-xs text-rose-800 dark:text-rose-200 flex items-start gap-2">
                    <XCircle className="w-4 h-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
                    <div>
                      <span className="font-semibold">Capture failed — {capture.failure_category || 'Error'}: </span>
                      <span>{capture.failure_reason || 'Unable to reach target.'}</span>
                    </div>
                  </div>
                )}

                <div className="grid grid-cols-1 xl:grid-cols-5 gap-5">
                  {/* Left: Screenshot Preview */}
                  <div className="xl:col-span-3 space-y-2">
                    {capture.screenshot_filename && !forensicImgError ? (
                      <div className="rounded-xl overflow-hidden border border-slate-200 dark:border-[#1E3252] bg-slate-950">
                        <div className="px-3 py-1.5 bg-slate-100 dark:bg-[#0D1A30] border-b border-slate-200 dark:border-[#1E3252] flex items-center justify-between text-[11px]">
                          <span className="font-mono text-slate-600 dark:text-slate-300 truncate">
                            {capture.screenshot_filename}
                          </span>
                          <a
                            href={api.getForensicScreenshotUrl(investigation.id, capture.captured_at)}
                            target="_blank"
                            rel="noreferrer"
                            className="inline-flex items-center gap-1 text-blue-600 dark:text-cyan-400 hover:underline shrink-0 ml-2"
                          >
                            Full Size <ExternalLink className="w-3 h-3" />
                          </a>
                        </div>
                        <img
                          src={api.getForensicScreenshotUrl(investigation.id, capture.captured_at)}
                          alt={`Forensic screenshot for ${investigation.domain}`}
                          onError={() => setForensicImgError(true)}
                          className="w-full h-auto max-h-[420px] object-contain bg-slate-950"
                        />
                      </div>
                    ) : (
                      <div className="soc-subcard p-10 text-center space-y-1.5">
                        <XCircle className="w-6 h-6 text-slate-400 mx-auto" />
                        <p className="text-xs text-slate-600 dark:text-slate-400">
                          No PNG image stored ({capture.failure_category || 'unreachable target'}).
                        </p>
                      </div>
                    )}
                  </div>

                  {/* Right: Forensic Metadata */}
                  <div className="xl:col-span-2 soc-subcard p-4 space-y-1">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      Evidence Metadata
                    </h4>
                    <InfoRow label="Capture ID" value={capture.id} mono />
                    <InfoRow label="Capture Status" value={capture.status.toUpperCase()} />
                    <InfoRow label="UTC Timestamp" value={capture.captured_at} mono />
                    <InfoRow label="Final URL" value={capture.final_url || 'Data unavailable'} mono />
                    <InfoRow
                      label="HTTP Status"
                      value={capture.http_status !== null && capture.http_status !== undefined ? String(capture.http_status) : 'Data unavailable'}
                      mono
                    />
                    <InfoRow label="Page Title" value={capture.page_title || 'Data unavailable'} />
                    <InfoRow
                      label="PNG Size"
                      value={capture.screenshot_size_bytes ? `${(capture.screenshot_size_bytes / 1024).toFixed(1)} KB` : 'Data unavailable'}
                      mono
                    />
                    <InfoRow label="Browser Engine" value={capture.browser_engine} mono />
                    {capture.failure_category && (
                      <InfoRow
                        label="Gate / Failure Reason"
                        value={`${capture.failure_category}: ${capture.failure_reason}`}
                      />
                    )}

                    {capture.screenshot_sha256 && (
                      <div className="pt-2.5 mt-2 border-t border-slate-200 dark:border-[#1E3252] space-y-1">
                        <div className="flex items-center justify-between">
                          <span className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                            Screenshot SHA-256
                          </span>
                          <button
                            type="button"
                            onClick={() => handleCopyHash(capture.screenshot_sha256)}
                            className="inline-flex items-center gap-1 text-[10px] text-blue-600 dark:text-cyan-400 hover:underline"
                          >
                            {copiedHash ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                            {copiedHash ? 'Copied' : 'Copy'}
                          </button>
                        </div>
                        <code className="block p-2 rounded bg-white dark:bg-[#071020] border border-slate-200 dark:border-[#1E3252] text-[10px] font-mono text-blue-700 dark:text-cyan-300 break-all">
                          {capture.screenshot_sha256}
                        </code>
                      </div>
                    )}
                  </div>
                </div>

                {/* Redirect Chain Table */}
                <div className="soc-subcard p-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2.5">
                    Observed Main-Frame Redirect Chain ({capture.redirect_chain?.length || 0} hop{capture.redirect_chain?.length === 1 ? '' : 's'})
                  </h4>
                  {capture.redirect_chain && capture.redirect_chain.length > 0 ? (
                    <div className="space-y-2">
                      {capture.redirect_chain.map((hop, idx) => (
                        <div
                          key={idx}
                          className="flex flex-wrap items-center gap-2 text-xs p-2 rounded bg-white dark:bg-[#071020] border border-slate-200 dark:border-[#1E3252]"
                        >
                          <span className="font-mono text-[10px] px-1.5 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-slate-600 dark:text-slate-300">
                            #{idx + 1}
                          </span>
                          <span
                            className={`font-mono text-[10px] font-bold px-1.5 py-0.5 rounded ${
                              hop.status >= 300 && hop.status < 400
                                ? 'bg-amber-100 dark:bg-amber-500/15 text-amber-800 dark:text-amber-300'
                                : hop.status >= 400
                                ? 'bg-rose-100 dark:bg-rose-500/15 text-rose-800 dark:text-rose-300'
                                : 'bg-emerald-100 dark:bg-emerald-500/15 text-emerald-800 dark:text-emerald-300'
                            }`}
                          >
                            HTTP {hop.status}
                          </span>
                          <ArrowRight className="w-3 h-3 text-slate-400 shrink-0" />
                          <span className="font-mono text-slate-800 dark:text-slate-200 break-all flex-1">
                            {hop.url}
                          </span>
                          <span className="text-[10px] text-slate-400 shrink-0">{hop.timestamp}</span>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <p className="text-xs text-slate-500 dark:text-slate-400">
                      No HTTP navigation hops recorded.
                    </p>
                  )}
                </div>
              </div>
            )}
          </div>

          {/* Periodic / On-Demand Re-scan & Change Diff Log */}
          <div className="soc-card p-5 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <RefreshCw className="w-4 h-4 text-indigo-600 dark:text-indigo-400" />
                  Re-scan Monitoring &amp; Change Diff Alerts
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Compares live IP, DNS, SSL issuer/validity, HTTP status, and detected payment identifiers against the stored snapshot.
                </p>
              </div>
              <button
                type="button"
                onClick={handleRescan}
                disabled={rescanning}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-60 text-white text-xs font-semibold shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${rescanning ? 'animate-spin' : ''}`} />
                {rescanning ? 'Re-scanning...' : 'Re-scan & Check Changes'}
              </button>
            </div>
            {rescanError && (
              <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3 text-xs text-rose-700 dark:text-rose-300">
                {rescanError}
              </div>
            )}
            {rescanLogs.length === 0 ? (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No re-scans recorded yet. Click <strong>Re-scan &amp; Check Changes</strong> to compare live telemetry against the previous snapshot.
              </p>
            ) : (
              <div className="space-y-2.5 max-h-64 overflow-y-auto pr-1">
                {rescanLogs.map((log) => (
                  <div key={log.id} className="soc-subcard p-3 space-y-2 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span
                        className={`text-[10px] font-bold uppercase px-2 py-0.5 rounded border ${
                          log.has_changes
                            ? 'bg-amber-50 dark:bg-amber-500/15 text-amber-800 dark:text-amber-300 border-amber-300 dark:border-amber-500/40'
                            : 'bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30'
                        }`}
                      >
                        {log.has_changes ? `${log.changes.length} Change(s) Detected` : 'No Changes Detected'}
                      </span>
                      <span className="text-[10px] text-slate-400 font-mono">
                        {new Date(log.scanned_at).toLocaleString()}
                      </span>
                    </div>
                    {log.has_changes && (
                      <div className="space-y-1">
                        {log.changes.map((ch, idx) => (
                          <div key={idx} className="text-[11px] flex flex-wrap items-center gap-1.5 font-mono">
                            <span className="font-sans font-semibold text-slate-700 dark:text-slate-200">
                              {ch.field}:
                            </span>
                            <span className="text-rose-600 dark:text-rose-400 line-through">{ch.previous}</span>
                            <ArrowRight className="w-3 h-3 text-slate-400" />
                            <span className="text-emerald-700 dark:text-emerald-400 font-semibold">{ch.current}</span>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Manual Evidence & QR / Screenshot Upload */}
          <div className="soc-card p-5 space-y-3">
            <div>
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <ImageIcon className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
                Attach Manual Evidence (Screenshots, QR Images, PDF, CSV, XLSX, TXT)
              </h3>
              <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                Every attached file is validated, SHA-256 hashed, and stored under <code>backend/evidence/uploads/</code> for chain-of-custody verification.
              </p>
            </div>
            <FileUploadDropzone
              title="Drop manual evidence file here"
              subtitle="Supports CSV, XLSX, PDF, PNG, JPG/JPEG (screenshots / QR images), and TXT (max 10 MB)."
              uploadedFiles={evidenceUploads}
              onUpload={async (file) => {
                const res = await api.uploadInvestigationEvidence(investigation.id, file);
                if (res?.evidence) {
                  setEvidenceUploads((prev) => [res.evidence, ...prev]);
                }
                if (onUpdated) onUpdated();
                return res;
              }}
              renderFileAction={(f) => (
                <a
                  href={api.getEvidenceFileUrl(investigation.id, f.id)}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-blue-50 dark:bg-blue-600/20 hover:bg-blue-100 dark:hover:bg-blue-600/35 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30 text-[11px] font-semibold"
                >
                  Open <ExternalLink className="w-3 h-3" />
                </a>
              )}
            />
          </div>
        </div>
      )}

      {/* TAB 3: Payments & 16 Red Flags */}
      {activeTab === 'payments' && (
        <div className="space-y-5">
          <div className="soc-card p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <CreditCard className="w-4 h-4 text-blue-600 dark:text-cyan-400" />
                  Passive Payment Mode &amp; Weighted Red-Flag Scanner
                </h3>
                <p className="text-[11px] text-slate-500 dark:text-slate-400 mt-0.5">
                  Passively inspects extracted HTML/text via Cheerio for UPI, QR, IMPS/NEFT/RTGS, cards, net banking, gateways, wallets, crypto, gift cards &amp; payment links against 16 weighted red flags.
                </p>
              </div>
              <button
                type="button"
                onClick={handleScanPayments}
                disabled={scanningPayments}
                className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-60 text-white text-xs font-semibold shrink-0 transition-colors"
              >
                {scanningPayments ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <CreditCard className="w-3.5 h-3.5" />}
                {scanningPayments ? 'Scanning...' : paymentIntel ? 'Re-scan Payments' : 'Run Payment Scan'}
              </button>
            </div>

            {paymentError && (
              <div className="rounded-lg bg-rose-50 dark:bg-rose-500/10 border border-rose-200 dark:border-rose-500/30 p-3 text-xs text-rose-700 dark:text-rose-300 flex items-center gap-2">
                <XCircle className="w-4 h-4 shrink-0" />
                <span>{paymentError}</span>
              </div>
            )}

            {!paymentIntel && !scanningPayments && (
              <div className="soc-subcard p-8 text-center space-y-2">
                <CreditCard className="w-8 h-8 text-slate-400 mx-auto" />
                <p className="text-xs font-medium text-slate-700 dark:text-slate-300">
                  No payment intelligence scan stored for this investigation yet.
                </p>
                <p className="text-[11px] text-slate-500 dark:text-slate-400">
                  Click <strong>Run Payment Scan</strong> above to passively evaluate all 16 payment red flags and compute the weighted Payment Risk %.
                </p>
              </div>
            )}

            {paymentIntel && (
              <div className="space-y-4">
                {/* KPI Cards */}
                <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
                  <div className="soc-subcard p-3.5">
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Payment Risk %</div>
                    <div
                      className={`mt-1 text-2xl font-bold font-mono ${
                        paymentIntel.payment_risk_percent >= 65
                          ? 'text-rose-600 dark:text-rose-400'
                          : paymentIntel.payment_risk_percent >= 35
                          ? 'text-amber-600 dark:text-amber-400'
                          : 'text-emerald-600 dark:text-emerald-400'
                      }`}
                    >
                      {paymentIntel.payment_risk_percent}%
                    </div>
                    <div className="mt-2 h-1.5 w-full rounded-full bg-slate-200 dark:bg-[#1E3252] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          paymentIntel.payment_risk_percent >= 65
                            ? 'bg-rose-500'
                            : paymentIntel.payment_risk_percent >= 35
                            ? 'bg-amber-400'
                            : 'bg-emerald-500'
                        }`}
                        style={{ width: `${Math.min(100, paymentIntel.payment_risk_percent)}%` }}
                      />
                    </div>
                  </div>
                  <div className="soc-subcard p-3.5">
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Payment Mode</div>
                    <div className="mt-1 text-xs font-semibold text-slate-900 dark:text-white break-words">
                      {paymentIntel.payment_mode}
                    </div>
                  </div>
                  <div className="soc-subcard p-3.5">
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Gateway Identified</div>
                    <div className="mt-1 text-sm font-bold text-slate-900 dark:text-white">
                      {paymentIntel.gateway_identified}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 dark:text-slate-400 truncate">
                      {paymentIntel.gateway_domain}
                    </div>
                  </div>
                  <div className="soc-subcard p-3.5">
                    <div className="text-[11px] text-slate-500 dark:text-slate-400">Red Flags Triggered</div>
                    <div className="mt-1 text-2xl font-bold font-mono text-slate-900 dark:text-white">
                      {paymentIntel.flags_count}{' '}
                      <span className="text-xs font-normal text-slate-500">
                        / {paymentIntel.total_flags_evaluated || 16}
                      </span>
                    </div>
                  </div>
                </div>

                {/* AI Explanation */}
                <div className="rounded-lg bg-blue-50 dark:bg-blue-500/10 border border-blue-200 dark:border-blue-500/25 p-3.5">
                  <div className="text-[11px] font-semibold text-blue-700 dark:text-cyan-300 mb-1 flex items-center gap-1.5">
                    <BrainCircuit className="w-3.5 h-3.5" />
                    AI Payment Risk Explanation
                  </div>
                  <p className="text-xs text-slate-700 dark:text-slate-200 leading-relaxed">
                    {paymentIntel.ai_explanation}
                  </p>
                </div>

                {/* Structured Indicators + Human Verification */}
                <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
                  <div className="soc-subcard p-4">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-2">
                      Payment Forensic Indicators
                    </h4>
                    <InfoRow label="Beneficiary Visible" value={paymentIntel.beneficiary_visible} />
                    <InfoRow label="Anonymous Payment Indicator" value={paymentIntel.anonymous_payment_indicator} />
                    <InfoRow label="Suspicious Payment Indicator" value={paymentIntel.suspicious_payment_indicator} />
                    <InfoRow
                      label="Illegal/Unauthorised Gateway"
                      value={paymentIntel.illegal_unauthorised_gateway_indicator}
                    />
                    <InfoRow label="Gateway Domain" value={paymentIntel.gateway_domain} mono />
                    <InfoRow label="Scanned At (UTC)" value={paymentIntel.scanned_at} mono />
                  </div>

                  <div className="soc-subcard p-4 space-y-3">
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                      Human Verification Status
                    </h4>
                    <select
                      value={paymentIntel.human_verification_status}
                      onChange={(e) => handlePaymentVerificationChange(e.target.value)}
                      disabled={savingPaymentStatus}
                      className="soc-input w-full px-3 py-2 text-xs"
                    >
                      <option value="Pending Human Verification">Pending Human Verification</option>
                      <option value="Verified Safe">Verified Safe</option>
                      <option value="Confirmed Suspicious">Confirmed Suspicious</option>
                      <option value="Escalated to NPCI/Bank">Escalated to NPCI/Bank</option>
                      <option value="No Payment Signals">No Payment Signals</option>
                    </select>

                    {/* Extracted Artifacts Preview */}
                    <div className="pt-2 border-t border-slate-200 dark:border-[#1E3252] space-y-1.5 text-[11px]">
                      <div className="font-semibold text-slate-600 dark:text-slate-300">Extracted Payment Artifacts</div>
                      {paymentIntel.artifacts?.upiIds?.length > 0 && (
                        <div className="font-mono text-slate-700 dark:text-slate-200">
                          <strong>UPI:</strong> {paymentIntel.artifacts.upiIds.join(', ')}
                        </div>
                      )}
                      {paymentIntel.artifacts?.ifscCodes?.length > 0 && (
                        <div className="font-mono text-slate-700 dark:text-slate-200">
                          <strong>IFSC:</strong> {paymentIntel.artifacts.ifscCodes.join(', ')}
                        </div>
                      )}
                      {paymentIntel.artifacts?.cryptoAddresses?.length > 0 && (
                        <div className="font-mono text-slate-700 dark:text-slate-200 break-all">
                          <strong>Crypto:</strong> {paymentIntel.artifacts.cryptoAddresses.join(', ')}
                        </div>
                      )}
                      {paymentIntel.artifacts?.giftCards?.length > 0 && (
                        <div className="text-slate-700 dark:text-slate-200">
                          <strong>Gift Cards:</strong> {paymentIntel.artifacts.giftCards.join(', ')}
                        </div>
                      )}
                      {paymentIntel.artifacts?.qrReferences?.length > 0 && (
                        <div className="text-slate-700 dark:text-slate-200">
                          <strong>QR Refs:</strong> {paymentIntel.artifacts.qrReferences.join(', ')}
                        </div>
                      )}
                      {!paymentIntel.artifacts?.upiIds?.length &&
                        !paymentIntel.artifacts?.ifscCodes?.length &&
                        !paymentIntel.artifacts?.cryptoAddresses?.length &&
                        !paymentIntel.artifacts?.giftCards?.length &&
                        !paymentIntel.artifacts?.qrReferences?.length && (
                          <div className="text-slate-500 italic">No embedded payment artifacts extracted.</div>
                        )}
                    </div>
                  </div>
                </div>

                {/* All 16 Red Flags Breakdown */}
                <div className="space-y-2">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400">
                    16 Weighted Payment Red-Flag Checks
                  </h4>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {(paymentIntel.triggered_flags || []).map((flag) => (
                      <div
                        key={flag.id}
                        className={`p-3 rounded-lg border text-xs flex items-start justify-between gap-2.5 ${
                          flag.triggered
                            ? 'bg-rose-50/70 dark:bg-rose-500/10 border-rose-200 dark:border-rose-500/30'
                            : 'bg-slate-50/70 dark:bg-[#0D1A30] border-slate-200 dark:border-[#1E3252]'
                        }`}
                      >
                        <div className="space-y-0.5">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <span className="font-mono text-[10px] font-bold px-1.5 py-0.5 rounded bg-white dark:bg-[#071020] border border-slate-200 dark:border-[#1E3252]">
                              {flag.id}
                            </span>
                            <span className="font-semibold text-slate-900 dark:text-white">{flag.label}</span>
                          </div>
                          <p className="text-[11px] text-slate-600 dark:text-slate-400 leading-relaxed">
                            {flag.evidence}
                          </p>
                        </div>
                        <span
                          className={`shrink-0 font-mono text-[10px] font-bold px-2 py-0.5 rounded ${
                            flag.triggered
                              ? 'bg-rose-600 text-white'
                              : 'bg-slate-200 dark:bg-slate-800 text-slate-600 dark:text-slate-400'
                          }`}
                        >
                          {flag.triggered ? `+${flag.weight}` : 'Clear'}
                        </span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 4: Domain & DNS */}
      {activeTab === 'domain' && (
        <div className="soc-card p-5">
          <div className="flex items-center justify-between mb-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
              <Globe className="w-4 h-4 text-blue-500" />
              Domain Registration (ICANN/RDAP) & DNS Records
            </h3>
            <StatusPill
              status={
                ext.rdap?.status === 'live' || ext.dns?.status === 'live' ? 'live' : ext.rdap?.status || 'unavailable'
              }
            />
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-x-8">
            <div>
              <InfoRow label="Domain Name" value={di.domain || investigation.domain} mono />
              <InfoRow label="Registration Date" value={di.registrationDate} mono />
              <InfoRow label="Expiry Date" value={di.expiryDate} mono />
              <InfoRow label="Domain Age" value={di.domainAgeLabel} />
              <InfoRow label="Registrar" value={di.registrar} />
            </div>
            <div>
              <InfoRow label="Nameservers" value={(di.nameservers || []).join(', ')} mono />
              <InfoRow label="Resolved IP(s)" value={(di.ipAddresses || []).join(', ')} mono />
              <InfoRow label="Reverse DNS" value={(di.reverseDns || []).join(', ') || 'None'} mono />
              <InfoRow
                label="MX Records"
                value={(di.dnsRecords?.MX || []).join(', ') || 'None'}
                mono
              />
              <InfoRow
                label="TXT / SPF Records"
                value={(di.dnsRecords?.TXT || []).slice(0, 3).join(' | ') || 'None'}
                mono
              />
            </div>
          </div>
          {ext.rdap?.status === 'unavailable' && (
            <p className="mt-3 text-[11px] text-amber-800 dark:text-amber-300 bg-amber-50 dark:bg-amber-500/10 border border-amber-200 dark:border-amber-500/20 rounded p-2.5">
              RDAP Note: {ext.rdap.reason}
            </p>
          )}
        </div>
      )}

      {/* TAB 3: SSL, HTTP & External APIs */}
      {activeTab === 'security' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
            <div className="soc-card p-5">
              <div className="flex items-center justify-between mb-3">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                  <Lock className="w-4 h-4 text-blue-500 dark:text-cyan-400" />
                  SSL/TLS & Passive Page Behaviour
                </h3>
                <StatusPill
                  status={
                    ext.ssl?.status === 'live' || ext.http?.status === 'live'
                      ? 'live'
                      : investigation.is_sample
                      ? 'sample'
                      : 'unavailable'
                  }
                />
              </div>
              <InfoRow
                label="HTTPS Available"
                value={sec.httpsAvailable ? 'Yes (HTTPS alone is NOT proof of safety)' : 'No'}
              />
              <InfoRow label="SSL Certificate Status" value={sec.sslStatus} />
              <InfoRow label="SSL Issuer" value={sec.sslIssuer} />
              <InfoRow label="SSL Valid Until" value={sec.sslValidTo} mono />
              <InfoRow label="Domain Reputation" value={sec.domainReputation} />
              <InfoRow label="Blacklist Detections" value={String(sec.blacklistDetections ?? 'Data unavailable')} />
              <InfoRow
                label="Hosting & IP Info"
                value={
                  sec.hostingInfo
                    ? `${sec.hostingInfo.ip} | ${sec.hostingInfo.asn} | ${sec.hostingInfo.org} (${sec.hostingInfo.country})`
                    : 'Data unavailable'
                }
                mono
              />
              <InfoRow
                label="Website Redirects"
                value={(sec.redirects || []).map((r) => `[${r.status}] ${r.url}`).join(' → ') || 'None observed'}
                mono
              />
              <InfoRow
                label="Suspicious Scripts / Page"
                value={(sec.suspiciousScripts || []).length ? sec.suspiciousScripts.join(' | ') : 'None safely observed'}
              />
            </div>

            {/* External Threat Intel & Screenshot */}
            <div className="soc-card p-5 space-y-4">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <Server className="w-4 h-4 text-blue-500" />
                External Threat Intelligence Integrations
              </h3>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="soc-subcard p-3 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">ICANN / RDAP</span>
                    <StatusPill status={ext.rdap?.status || 'unavailable'} />
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    {ext.rdap?.reason || ext.rdap?.message || 'Data unavailable'}
                  </p>
                </div>

                <div className="soc-subcard p-3 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">DNS & IP Lookup</span>
                    <StatusPill status={ext.dns?.status || 'unavailable'} />
                  </div>
                  <p className="text-[11px] text-slate-500 dark:text-slate-400">
                    {ext.dns?.reason || ext.dns?.message || 'Data unavailable'}
                  </p>
                </div>

                <div className="soc-subcard p-3 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">VirusTotal API v3</span>
                    <StatusPill status={ext.virusTotal?.status || 'unavailable'} />
                  </div>
                  {ext.virusTotal?.malicious !== null && ext.virusTotal?.malicious !== undefined ? (
                    <div className="text-xs font-mono text-slate-800 dark:text-slate-200">
                      Malicious: <span className="text-rose-500">{ext.virusTotal.malicious}</span> | Suspicious:{' '}
                      <span className="text-amber-500">{ext.virusTotal.suspicious}</span>
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Data unavailable — {ext.virusTotal?.reason || ext.virusTotal?.message || 'API unavailable'}
                    </p>
                  )}
                </div>

                <div className="soc-subcard p-3 space-y-1">
                  <div className="flex items-center justify-between">
                    <span className="text-xs font-semibold text-slate-900 dark:text-white">URLScan.io API</span>
                    <StatusPill status={ext.urlScan?.status || 'unavailable'} />
                  </div>
                  {ext.urlScan?.verdictScore !== null && ext.urlScan?.verdictScore !== undefined ? (
                    <div className="space-y-1">
                      <p className="text-xs font-mono text-slate-800 dark:text-slate-200">
                        Score: {ext.urlScan.verdictScore} ({ext.urlScan.verdictMalicious ? 'Malicious' : 'Clean verdict'})
                      </p>
                      {ext.urlScan.reportUrl && (
                        <a
                          href={ext.urlScan.reportUrl}
                          target="_blank"
                          rel="noreferrer"
                          className="inline-flex items-center gap-1 text-[11px] text-blue-600 dark:text-cyan-400 hover:underline"
                        >
                          View URLScan Report <ExternalLink className="w-3 h-3" />
                        </a>
                      )}
                    </div>
                  ) : (
                    <p className="text-[11px] text-slate-500 dark:text-slate-400">
                      Data unavailable — {ext.urlScan?.reason || ext.urlScan?.message || 'API unavailable'}
                    </p>
                  )}
                </div>
              </div>

              {ext.urlScan?.screenshotUrl && !screenshotError && (
                <div className="pt-2">
                  <div className="text-xs font-semibold text-slate-700 dark:text-slate-300 flex items-center gap-1.5 mb-2">
                    <ImageIcon className="w-3.5 h-3.5 text-blue-500" />
                    URLScan.io Safe Visual Snapshot
                  </div>
                  <img
                    src={ext.urlScan.screenshotUrl}
                    alt={`URLScan snapshot for ${investigation.domain}`}
                    onError={() => setScreenshotError(true)}
                    className="w-full max-h-56 object-cover rounded-lg border border-slate-200 dark:border-[#1E3252]"
                  />
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: Matched Cybercrime Complaints & Human Review */}
      {activeTab === 'complaints' && (
        <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
          <div className="soc-card p-5">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2 mb-3">
              <FileWarning className="w-4 h-4 text-rose-500" />
              Matched Cybercrime Complaints ({complaintDetails.length})
            </h3>
            {complaintDetails.length > 0 ? (
              <div className="space-y-2.5">
                {complaintDetails.map((c) => (
                  <div key={c.id} className="soc-subcard p-3">
                    <div className="flex items-center justify-between gap-2 mb-1">
                      <span className="font-mono text-xs font-semibold text-blue-700 dark:text-cyan-300">
                        {c.complaint_ref}
                      </span>
                      <span className="text-[11px] px-2 py-0.5 rounded bg-rose-100 dark:bg-rose-500/15 text-rose-700 dark:text-rose-300 border border-rose-200 dark:border-rose-500/30">
                        {c.category}
                      </span>
                    </div>
                    <p className="text-xs text-slate-700 dark:text-slate-300 leading-relaxed">{c.summary}</p>
                    <div className="mt-1.5 text-[11px] text-slate-500 dark:text-slate-400 flex flex-wrap gap-3">
                      <span>Region: {c.complainant_region}</span>
                      {c.amount_inr > 0 && <span>Reported Loss: INR {Number(c.amount_inr).toLocaleString()}</span>}
                      {Boolean(c.is_sample) && (
                        <span className="text-amber-600 dark:text-amber-300">(Illustrative Sample)</span>
                      )}
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-slate-500 dark:text-slate-400">
                No matching records found in the uploaded cybercrime complaint dataset for this domain or resolved IP.
              </p>
            )}
          </div>

          <div className="soc-card p-5 space-y-4">
            <div className="flex items-center justify-between gap-2">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
                <ClipboardCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
                Human Verification Workflow
              </h3>
              <span className="text-[10px] font-semibold px-2 py-0.5 rounded-full bg-blue-50 dark:bg-blue-500/15 text-blue-700 dark:text-cyan-300 border border-blue-200 dark:border-blue-500/30">
                {verificationDecision}
              </span>
            </div>

            {/* Quick Decision Action Buttons */}
            <div className="flex flex-wrap gap-2">
              <button
                type="button"
                disabled={savingReview}
                onClick={() => handleDecisionButton('Accepted')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  verificationDecision === 'Accepted'
                    ? 'bg-emerald-600 text-white border-emerald-600'
                    : 'bg-emerald-50 dark:bg-emerald-500/10 text-emerald-700 dark:text-emerald-300 border-emerald-200 dark:border-emerald-500/30 hover:bg-emerald-100 dark:hover:bg-emerald-500/20'
                }`}
              >
                Accept
              </button>
              <button
                type="button"
                disabled={savingReview}
                onClick={() => handleDecisionButton('Rejected')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  verificationDecision === 'Rejected'
                    ? 'bg-rose-600 text-white border-rose-600'
                    : 'bg-rose-50 dark:bg-rose-500/10 text-rose-700 dark:text-rose-300 border-rose-200 dark:border-rose-500/30 hover:bg-rose-100 dark:hover:bg-rose-500/20'
                }`}
              >
                Reject
              </button>
              <button
                type="button"
                disabled={savingReview}
                onClick={() => handleDecisionButton('Requires Further Examination')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  verificationDecision === 'Requires Further Examination'
                    ? 'bg-amber-600 text-white border-amber-600'
                    : 'bg-amber-50 dark:bg-amber-500/10 text-amber-800 dark:text-amber-300 border-amber-200 dark:border-amber-500/30 hover:bg-amber-100 dark:hover:bg-amber-500/20'
                }`}
              >
                Requires Further Examination
              </button>
              <button
                type="button"
                disabled={savingReview}
                onClick={() => handleDecisionButton('Benign/False Positive')}
                className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors ${
                  verificationDecision === 'Benign/False Positive'
                    ? 'bg-slate-700 text-white border-slate-700'
                    : 'bg-slate-100 dark:bg-slate-800 text-slate-700 dark:text-slate-300 border-slate-200 dark:border-slate-700 hover:bg-slate-200 dark:hover:bg-slate-700'
                }`}
              >
                Benign/False Positive
              </button>
            </div>

            <form onSubmit={handleSaveReview} className="space-y-3">
              {/* Modify 21-Category Fraud Classification */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                    Modify Fraud Category (21 Standard Categories)
                  </label>
                  <select
                    value={verifiedCategory}
                    onChange={(e) => {
                      setVerifiedCategory(e.target.value);
                      if (e.target.value !== investigation.fraud_category) {
                        setVerificationDecision('Modified');
                      }
                    }}
                    className="soc-input w-full px-3 py-2 text-xs"
                  >
                    {fraudCategories.map((cat) => (
                      <option key={cat} value={cat}>
                        {cat}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">Review Disposition</label>
                  <select
                    value={reviewStatus}
                    onChange={(e) => setReviewStatus(e.target.value)}
                    className="soc-input w-full px-3 py-2 text-xs"
                  >
                    <option value="Pending Human Review">Pending Human Review</option>
                    <option value="Reviewed">Reviewed</option>
                    <option value="Requires Further Examination">Requires Further Examination</option>
                    <option value="Escalated for Takedown">Escalated for Takedown</option>
                    <option value="Cleared / Benign">Cleared / Benign</option>
                  </select>
                </div>
              </div>

              {/* Confirm Individual Red Flags */}
              {ai.warningSigns && ai.warningSigns.length > 0 && (
                <div className="soc-subcard p-3 space-y-2">
                  <div className="text-[11px] font-semibold text-slate-600 dark:text-slate-300">
                    Confirm Individual Red Flags ({confirmedFlags.length}/{ai.warningSigns.length} confirmed)
                  </div>
                  <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                    {ai.warningSigns.map((w, idx) => {
                      const checked = confirmedFlags.includes(w.factor);
                      return (
                        <label
                          key={idx}
                          className="flex items-start gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer"
                        >
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleConfirmedFlag(w.factor)}
                            className="mt-0.5 accent-emerald-600"
                          />
                          <span>
                            <strong className="text-slate-900 dark:text-white">{w.factor}</strong>{' '}
                            <span className="text-[11px] text-slate-500">(+{w.weight} pts)</span>
                          </span>
                        </label>
                      );
                    })}
                  </div>
                </div>
              )}

              <div>
                <label className="block text-xs text-slate-500 dark:text-slate-400 mb-1">Reviewer Remarks</label>
                <textarea
                  rows={3}
                  value={reviewerNotes}
                  onChange={(e) => setReviewerNotes(e.target.value)}
                  placeholder="Record manual verification observations, registrar abuse ticket ID, or NPCI reference..."
                  className="soc-input w-full px-3 py-2 text-xs placeholder-slate-400 dark:placeholder-slate-500"
                />
              </div>
              <div className="flex items-center justify-between gap-3">
                <span className="text-[11px] text-slate-500 dark:text-slate-400 flex items-center gap-1">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-500" />
                  AI category: <strong>{investigation.fraud_category}</strong>
                </span>
                <button
                  type="submit"
                  disabled={savingReview}
                  className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold transition-colors"
                >
                  {savingReview ? 'Saving...' : 'Save Verification & Remarks'}
                </button>
              </div>
              {saveMessage && <p className="text-xs text-emerald-600 dark:text-emerald-400">{saveMessage}</p>}
            </form>
          </div>
        </div>
      )}
    </div>
  );
}
