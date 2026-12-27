import { getDb } from '../db/database.js';
import { DEFAULT_PAYMENT_RED_FLAG_WEIGHTS } from './paymentIntelligenceService.js';
import { FRAUD_CATEGORIES } from './aiAnalysisService.js';

export const DEFAULT_RED_FLAG_WEIGHTS = {
  newly_registered_30d: 22,
  recently_registered_90d: 12,
  brand_impersonation: 26,
  high_risk_tld: 8,
  lure_keywords: 14,
  virustotal_high: 30,
  virustotal_low: 14,
  urlscan_malicious: 22,
  cross_domain_redirect: 15,
  suspicious_scripts: 18,
  ssl_invalid_or_expired: 14,
  shared_flagged_ip: 20,
  repeated_complaints: 28,
  single_complaint: 18,
};

export const DEFAULT_THRESHOLDS = {
  mediumMin: 35,
  highMin: 65,
};

export function getScoringRules() {
  const db = getDb();
  const row = db.prepare("SELECT * FROM scoring_rules WHERE id = 'default'").get();

  if (!row) {
    const defaults = {
      red_flag_weights: { ...DEFAULT_RED_FLAG_WEIGHTS },
      payment_risk_weights: { ...DEFAULT_PAYMENT_RED_FLAG_WEIGHTS },
      thresholds: { ...DEFAULT_THRESHOLDS },
      fraud_categories: [...FRAUD_CATEGORIES],
      updated_at: new Date().toISOString(),
    };
    saveScoringRules(defaults);
    return defaults;
  }

  return {
    red_flag_weights: { ...DEFAULT_RED_FLAG_WEIGHTS, ...JSON.parse(row.red_flag_weights_json || '{}') },
    payment_risk_weights: { ...DEFAULT_PAYMENT_RED_FLAG_WEIGHTS, ...JSON.parse(row.payment_risk_weights_json || '{}') },
    thresholds: { ...DEFAULT_THRESHOLDS, ...JSON.parse(row.thresholds_json || '{}') },
    fraud_categories: JSON.parse(row.fraud_categories_json || '[]').length
      ? JSON.parse(row.fraud_categories_json)
      : [...FRAUD_CATEGORIES],
    updated_at: row.updated_at,
  };
}

export function saveScoringRules({ red_flag_weights, payment_risk_weights, thresholds, fraud_categories }) {
  const db = getDb();
  const now = new Date().toISOString();

  const cleanNumberMap = (input, defaults) => {
    const out = { ...defaults };
    if (input && typeof input === 'object') {
      for (const key of Object.keys(defaults)) {
        if (input[key] !== undefined && Number.isFinite(Number(input[key]))) {
          out[key] = Math.max(0, Math.min(100, Math.round(Number(input[key]))));
        }
      }
    }
    return out;
  };

  const nextRedFlags = cleanNumberMap(red_flag_weights, DEFAULT_RED_FLAG_WEIGHTS);
  const nextPayWeights = cleanNumberMap(payment_risk_weights, DEFAULT_PAYMENT_RED_FLAG_WEIGHTS);
  const mediumMin = Math.max(1, Math.min(90, Math.round(Number(thresholds?.mediumMin ?? DEFAULT_THRESHOLDS.mediumMin))));
  const highMin = Math.max(mediumMin + 1, Math.min(100, Math.round(Number(thresholds?.highMin ?? DEFAULT_THRESHOLDS.highMin))));
  const nextThresholds = { mediumMin, highMin };

  const nextCategories = Array.isArray(fraud_categories) && fraud_categories.length > 0
    ? [...new Set(fraud_categories.map((c) => String(c || '').trim()).filter(Boolean))]
    : [...FRAUD_CATEGORIES];

  db.prepare(`
    INSERT OR REPLACE INTO scoring_rules (
      id, red_flag_weights_json, payment_risk_weights_json, thresholds_json, fraud_categories_json, updated_at
    ) VALUES ('default', ?, ?, ?, ?, ?)
  `).run(
    JSON.stringify(nextRedFlags),
    JSON.stringify(nextPayWeights),
    JSON.stringify(nextThresholds),
    JSON.stringify(nextCategories),
    now
  );

  return {
    red_flag_weights: nextRedFlags,
    payment_risk_weights: nextPayWeights,
    thresholds: nextThresholds,
    fraud_categories: nextCategories,
    updated_at: now,
  };
}

/**
 * Recalculates risk_score, risk_level, and payment_risk_percent across all stored investigations
 * and payment_intelligence rows using the live SQLite rules & weights.
 */
export function recalculateAllRiskScores() {
  const db = getDb();
  const rules = getScoringRules();
  const { mediumMin, highMin } = rules.thresholds;

  const invRows = db.prepare('SELECT id, risk_score, risk_level, ai_analysis_json FROM investigations').all();
  let updatedInvestigations = 0;

  for (const row of invRows) {
    if (row.risk_score === null || row.risk_score === undefined) continue;
    const ai = JSON.parse(row.ai_analysis_json || '{}');
    const signs = Array.isArray(ai.warningSigns) ? ai.warningSigns : [];

    // Map each stored warningSign factor back to a configurable red-flag weight where possible
    let newScore = 0;
    const updatedSigns = signs.map((w) => {
      const f = String(w.factor || '').toLowerCase();
      let weight = Number(w.weight || 0);
      if (f.includes('< 30 days') || f.includes('newly registered')) weight = rules.red_flag_weights.newly_registered_30d;
      else if (f.includes('< 90 days')) weight = rules.red_flag_weights.recently_registered_90d;
      else if (f.includes('impersonat') || f.includes('lookalike')) weight = rules.red_flag_weights.brand_impersonation;
      else if (f.includes('tld')) weight = rules.red_flag_weights.high_risk_tld;
      else if (f.includes('lure keyword')) weight = rules.red_flag_weights.lure_keywords;
      else if (f.includes('confirmed malicious')) weight = rules.red_flag_weights.virustotal_high;
      else if (f.includes('low-volume vendor')) weight = rules.red_flag_weights.virustotal_low;
      else if (f.includes('urlscan')) weight = rules.red_flag_weights.urlscan_malicious;
      else if (f.includes('cross-domain')) weight = rules.red_flag_weights.cross_domain_redirect;
      else if (f.includes('script') || f.includes('behaviour')) weight = rules.red_flag_weights.suspicious_scripts;
      else if (f.includes('ssl') || f.includes('expired')) weight = rules.red_flag_weights.ssl_invalid_or_expired;
      else if (f.includes('shared infra')) weight = rules.red_flag_weights.shared_flagged_ip;
      else if (f.includes('repeated cybercrime') || f.includes('complaint correlation')) weight = rules.red_flag_weights.repeated_complaints;
      else if (f.includes('complaint reference')) weight = rules.red_flag_weights.single_complaint;

      newScore += weight;
      return { ...w, weight };
    });

    const clamped = signs.length === 0 ? row.risk_score : Math.max(0, Math.min(100, Math.round(newScore)));
    const newLevel = clamped >= highMin ? 'High Risk' : clamped >= mediumMin ? 'Medium Risk' : 'Low Risk';

    ai.warningSigns = updatedSigns;
    ai.riskScore = clamped;
    ai.riskLevel = newLevel;

    db.prepare('UPDATE investigations SET risk_score = ?, risk_level = ?, ai_analysis_json = ? WHERE id = ?').run(
      clamped,
      newLevel,
      JSON.stringify(ai),
      row.id
    );
    updatedInvestigations++;
  }

  // Recalculate payment_intelligence rows using live payment_risk_weights
  const payRows = db.prepare('SELECT investigation_id, triggered_flags_json FROM payment_intelligence').all();
  let updatedPayments = 0;
  for (const prow of payRows) {
    const flags = JSON.parse(prow.triggered_flags_json || '[]');
    let sum = 0;
    const updatedFlags = flags.map((f) => {
      const w = rules.payment_risk_weights[f.key] ?? f.weight;
      if (f.triggered) sum += w;
      return { ...f, weight: w };
    });
    const newRiskPct = Math.min(100, Math.round(sum));
    const suspicious = newRiskPct >= mediumMin || updatedFlags.filter((f) => f.triggered).length >= 3 ? 'Yes' : 'No';

    db.prepare(`
      UPDATE payment_intelligence
      SET triggered_flags_json = ?, payment_risk_percent = ?, suspicious_payment_indicator = ?, weights_used_json = ?
      WHERE investigation_id = ?
    `).run(
      JSON.stringify(updatedFlags),
      newRiskPct,
      suspicious,
      JSON.stringify(rules.payment_risk_weights),
      prow.investigation_id
    );
    updatedPayments++;
  }

  return { updatedInvestigations, updatedPayments, thresholds: rules.thresholds };
}
