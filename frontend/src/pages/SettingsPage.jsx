import React, { useEffect, useState } from 'react';
import {
  Settings,
  ShieldCheck,
  KeyRound,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Sun,
  Moon,
  Sliders,
  Save,
  Calculator,
} from 'lucide-react';
import { api } from '../api/client';
import { useTheme } from '../context/ThemeContext';

const formatKeyLabel = (key) =>
  key
    .replace(/^RF\d+_/, '')
    .replace(/_/g, ' ')
    .replace(/\b\w/g, (c) => c.toUpperCase());

export default function SettingsPage() {
  const [settings, setSettings] = useState(null);
  const [rules, setRules] = useState(null);
  const [categoriesText, setCategoriesText] = useState('');
  const [savingRules, setSavingRules] = useState(false);
  const [recalculating, setRecalculating] = useState(false);
  const [rulesMsg, setRulesMsg] = useState('');
  const [resetting, setResetting] = useState(false);
  const [message, setMessage] = useState('');
  const { theme, setTheme } = useTheme();

  const loadSettings = async () => {
    const res = await api.getSettings();
    setSettings(res);
    if (res.rules) {
      setRules(res.rules);
      setCategoriesText((res.rules.fraud_categories || []).join('\n'));
    }
  };

  useEffect(() => {
    loadSettings();
  }, []);

  const handleSaveRules = async (e) => {
    e.preventDefault();
    if (!rules) return;
    setSavingRules(true);
    setRulesMsg('');
    try {
      const fraudCategories = categoriesText
        .split(/\r?\n/)
        .map((s) => s.trim())
        .filter(Boolean);
      const res = await api.saveScoringRules({
        red_flag_weights: rules.red_flag_weights,
        payment_risk_weights: rules.payment_risk_weights,
        thresholds: rules.thresholds,
        fraud_categories: fraudCategories,
        recalculate: true,
      });
      setRules(res.rules);
      setCategoriesText((res.rules.fraud_categories || []).join('\n'));
      setRulesMsg(
        `Saved rules & recalculated ${res.recalculated?.updatedInvestigations ?? 0} investigation(s) and ${res.recalculated?.updatedPayments ?? 0} payment scan(s).`
      );
    } catch (err) {
      setRulesMsg(err.message);
    } finally {
      setSavingRules(false);
    }
  };

  const handleRecalculateNow = async () => {
    setRecalculating(true);
    setRulesMsg('');
    try {
      const res = await api.recalculateRiskScores();
      setRulesMsg(
        `Recalculated Risk % across ${res.updatedInvestigations} investigation(s) and ${res.updatedPayments} payment scan(s).`
      );
    } catch (err) {
      setRulesMsg(err.message);
    } finally {
      setRecalculating(false);
    }
  };

  const handleReset = async () => {
    setResetting(true);
    setMessage('');
    try {
      const res = await api.resetSampleData();
      setMessage(
        `Reset complete: restored ${res.investigations} illustrative investigations and ${res.complaints} illustrative complaints.`
      );
    } catch (err) {
      setMessage(err.message);
    } finally {
      setResetting(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Rules & Weights Configuration (SQLite Persisted) */}
      <div className="soc-card p-5 sm:p-6 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <Sliders className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
            <div>
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                Rules &amp; Weights (SQLite Persisted)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Edit red-flag weights, payment-risk weights, risk-level thresholds, and fraud categories live, then recalculate Risk % immediately.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleRecalculateNow}
            disabled={recalculating || !rules}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-100 dark:bg-[#0D1A30] hover:bg-slate-200 dark:hover:bg-[#15284A] border border-slate-200 dark:border-[#1E3252] text-xs font-semibold text-slate-800 dark:text-slate-200 transition-colors self-start"
          >
            <Calculator className={`w-3.5 h-3.5 text-blue-600 dark:text-cyan-400 ${recalculating ? 'animate-spin' : ''}`} />
            <span>{recalculating ? 'Recalculating...' : 'Recalculate Risk %'}</span>
          </button>
        </div>

        {rules ? (
          <form onSubmit={handleSaveRules} className="space-y-5">
            {/* Risk Level Thresholds */}
            <div className="soc-subcard p-4 space-y-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                Risk-Level Thresholds (0–100)
              </h3>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">Low Risk Range</label>
                  <div className="px-3 py-2 rounded-lg bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 font-mono text-emerald-700 dark:text-emerald-300 font-semibold">
                    0 – {Math.max(0, Number(rules.thresholds.mediumMin) - 1)}
                  </div>
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">Medium Risk Minimum</label>
                  <input
                    type="number"
                    min={1}
                    max={90}
                    value={rules.thresholds.mediumMin}
                    onChange={(e) =>
                      setRules((prev) => ({
                        ...prev,
                        thresholds: { ...prev.thresholds, mediumMin: Number(e.target.value) },
                      }))
                    }
                    className="soc-input w-full px-3 py-2 font-mono text-xs"
                  />
                </div>
                <div>
                  <label className="block text-slate-500 dark:text-slate-400 mb-1">High Risk Minimum</label>
                  <input
                    type="number"
                    min={2}
                    max={100}
                    value={rules.thresholds.highMin}
                    onChange={(e) =>
                      setRules((prev) => ({
                        ...prev,
                        thresholds: { ...prev.thresholds, highMin: Number(e.target.value) },
                      }))
                    }
                    className="soc-input w-full px-3 py-2 font-mono text-xs"
                  />
                </div>
              </div>
            </div>

            {/* Red-Flag Weights & Payment-Risk Weights */}
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
              <div className="soc-subcard p-4 space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                  Website Red-Flag Weights
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-72 overflow-y-auto pr-1">
                  {Object.entries(rules.red_flag_weights).map(([key, val]) => (
                    <label key={key} className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-slate-700 dark:text-slate-300 truncate">{formatKeyLabel(key)}</span>
                      <input
                        type="number"
                        min={0}
                        max={100}
                        value={val}
                        onChange={(e) =>
                          setRules((prev) => ({
                            ...prev,
                            red_flag_weights: { ...prev.red_flag_weights, [key]: Number(e.target.value) },
                          }))
                        }
                        className="soc-input w-16 px-2 py-1 text-center font-mono text-xs shrink-0"
                      />
                    </label>
                  ))}
                </div>
              </div>

              <div className="soc-subcard p-4 space-y-3">
                <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                  Payment Red-Flag Weights (16 Checks)
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 max-h-72 overflow-y-auto pr-1">
                  {Object.entries(rules.payment_risk_weights).map(([key, val]) => (
                    <label key={key} className="flex items-center justify-between gap-2 text-xs">
                      <span className="text-slate-700 dark:text-slate-300 truncate">{formatKeyLabel(key)}</span>
                      <input
                        type="number"
                        min={0}
                        max={100}
                        value={val}
                        onChange={(e) =>
                          setRules((prev) => ({
                            ...prev,
                            payment_risk_weights: { ...prev.payment_risk_weights, [key]: Number(e.target.value) },
                          }))
                        }
                        className="soc-input w-16 px-2 py-1 text-center font-mono text-xs shrink-0"
                      />
                    </label>
                  ))}
                </div>
              </div>
            </div>

            {/* Fraud Categories List */}
            <div className="soc-subcard p-4 space-y-2">
              <label className="block text-xs font-semibold uppercase tracking-wider text-slate-600 dark:text-slate-300">
                Fraud Categories (one per line)
              </label>
              <textarea
                rows={4}
                value={categoriesText}
                onChange={(e) => setCategoriesText(e.target.value)}
                className="soc-input w-full p-2.5 font-mono text-xs"
              />
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3">
              <span className="text-[11px] text-slate-500 dark:text-slate-400">
                Last updated: {rules.updated_at ? new Date(rules.updated_at).toLocaleString() : 'Default'}
              </span>
              <button
                type="submit"
                disabled={savingRules}
                className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold shadow-sm transition-colors"
              >
                <Save className="w-4 h-4" />
                <span>{savingRules ? 'Saving & Recalculating...' : 'Save Rules & Recalculate Risk %'}</span>
              </button>
            </div>
            {rulesMsg && (
              <p className="text-xs font-medium text-emerald-700 dark:text-emerald-400 bg-emerald-50 dark:bg-emerald-500/10 border border-emerald-200 dark:border-emerald-500/30 rounded-lg px-3 py-2">
                {rulesMsg}
              </p>
            )}
          </form>
        ) : (
          <p className="text-xs text-slate-500 dark:text-slate-400">Loading scoring rules...</p>
        )}
      </div>

      {/* Appearance / Theme Mode */}
      <div className="soc-card p-5 sm:p-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900 dark:text-white">Interface Theme Mode</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Switch between Dark Navy SOC mode and Light Government Enterprise mode.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={() => setTheme('light')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold border transition-colors ${
                theme === 'light'
                  ? 'bg-blue-600 text-white border-blue-600'
                  : 'bg-slate-100 dark:bg-[#0D1A30] text-slate-700 dark:text-slate-300 border-slate-200 dark:border-[#1E3252]'
              }`}
            >
              <Sun className="w-4 h-4" />
              Light Mode
            </button>
            <button
              onClick={() => setTheme('dark')}
              className={`inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold border transition-colors ${
                theme === 'dark'
                  ? 'bg-blue-600 text-white border-blue-600'
                  : 'bg-slate-100 dark:bg-[#0D1A30] text-slate-700 dark:text-slate-300 border-slate-200 dark:border-[#1E3252]'
              }`}
            >
              <Moon className="w-4 h-4" />
              Dark Navy Mode
            </button>
          </div>
        </div>
      </div>

      {/* External Integrations Status */}
      <div className="soc-card p-5 sm:p-6">
        <div className="flex items-center gap-2 mb-1">
          <KeyRound className="w-5 h-5 text-blue-600 dark:text-cyan-400" />
          <h2 className="text-base font-semibold text-slate-900 dark:text-white">Backend API &amp; Integration Health</h2>
        </div>
        <p className="text-xs text-slate-500 dark:text-slate-400 mb-5">
          All API keys are securely stored in backend environment variables (
          <code className="text-blue-700 dark:text-cyan-300">.env</code>) and never exposed to frontend code.
        </p>

        {settings ? (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {Object.values(settings.integrations).map((intg) => (
              <div key={intg.name} className="soc-subcard p-4 space-y-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-sm font-semibold text-slate-900 dark:text-white">{intg.name}</span>
                  {intg.configured ? (
                    <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded bg-emerald-50 dark:bg-emerald-500/15 text-emerald-700 dark:text-emerald-300 border border-emerald-200 dark:border-emerald-500/30 font-semibold uppercase">
                      <CheckCircle2 className="w-3 h-3" /> Active
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 text-[10px] px-2 py-0.5 rounded bg-amber-50 dark:bg-amber-500/15 text-amber-700 dark:text-amber-300 border border-amber-200 dark:border-amber-500/30 font-semibold uppercase">
                      <AlertTriangle className="w-3 h-3" /> Key Not Set
                    </span>
                  )}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">{intg.detail}</p>
              </div>
            ))}
          </div>
        ) : (
          <p className="text-xs text-slate-500 dark:text-slate-400">Loading integration status...</p>
        )}
      </div>

      {/* Safety & Governance Policy */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
        <div className="soc-card p-5 space-y-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-600 dark:text-emerald-400" />
            Mandatory Safety &amp; Legal Governance Controls
          </h3>
          <ul className="space-y-2 text-xs text-slate-700 dark:text-slate-300">
            <li>• <strong>Passive Read-Only Inspection:</strong> No brute-force login, exploitation, or form submission.</li>
            <li>• <strong>SSRF &amp; Private Network Protection:</strong> Loopback and internal RFC1918 IP targets are blocked.</li>
            <li>• <strong>Anti-Bias Scoring Safeguard:</strong> Single weak indicators never trigger High Risk classification; HTTPS alone never counts as proof of safety.</li>
            <li>• <strong>Evidence Preservation:</strong> Every dossier captures UTC timestamps and a SHA-256 evidence digest.</li>
            <li>• <strong>Human-in-the-Loop Enforcement:</strong> Analytical findings serve only as investigator assistance; human review is required before blocking or enforcement.</li>
          </ul>
        </div>

        <div className="soc-card p-5 space-y-4">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-white flex items-center gap-2">
            <Settings className="w-4 h-4 text-blue-600 dark:text-blue-400" />
            Demo &amp; Prototype Dataset Controls
          </h3>
          <p className="text-xs text-slate-500 dark:text-slate-400 leading-relaxed">
            Restore the initial illustrative cybercrime complaints and sample investigation dossiers for clean demonstrations. Uploaded CSVs and live investigations will be cleared on reset.
          </p>
          <button
            onClick={handleReset}
            disabled={resetting}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-slate-100 dark:bg-[#112240] hover:bg-slate-200 dark:hover:bg-[#18305A] border border-slate-300 dark:border-[#244375] text-xs font-semibold text-slate-900 dark:text-white transition-colors"
          >
            <RefreshCw className={`w-4 h-4 text-blue-600 dark:text-cyan-400 ${resetting ? 'animate-spin' : ''}`} />
            <span>{resetting ? 'Resetting...' : 'Reset Illustrative Sample Data'}</span>
          </button>
          {message && <p className="text-xs text-emerald-600 dark:text-emerald-400">{message}</p>}
        </div>
      </div>
    </div>
  );
}
