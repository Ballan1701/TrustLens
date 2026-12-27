import express from 'express';
import { getDb } from '../db/database.js';

const router = express.Router();

router.get('/summary', async (req, res) => {
  const db = getDb();

  const totalWebsites = db.prepare('SELECT COUNT(*) as c FROM investigations').get().c;
  const suspiciousWebsites = db
    .prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level IN ('High Risk', 'Medium Risk')")
    .get().c;
  const highRiskCount = db
    .prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level = 'High Risk'")
    .get().c;
  const lowRiskCount = db
    .prepare("SELECT COUNT(*) as c FROM investigations WHERE risk_level = 'Low Risk'")
    .get().c;
  const pendingReviewCount = db
    .prepare("SELECT COUNT(*) as c FROM investigations WHERE review_status = 'Pending Human Review'")
    .get().c;
  const maliciousIndicators = db
    .prepare(
      "SELECT COUNT(DISTINCT normalized_value) as c FROM indicators WHERE risk_tag IN ('High Risk', 'Malicious', 'Suspicious', 'Repeated')"
    )
    .get().c;
  const urlsDomainsCount = db
    .prepare(
      "SELECT COUNT(DISTINCT normalized_value) as c FROM indicators WHERE indicator_type IN ('url', 'domain')"
    )
    .get().c;
  const totalComplaints = db.prepare('SELECT COUNT(*) as c FROM complaints').get().c;

  const severityRows = db
    .prepare('SELECT risk_level as name, COUNT(*) as value FROM investigations GROUP BY risk_level')
    .all();

  const severityMap = new Map(severityRows.map((r) => [r.name, r.value]));
  const severityDistribution = [
    { name: 'High Risk', value: severityMap.get('High Risk') || 0, color: '#EF4444' },
    { name: 'Medium Risk', value: severityMap.get('Medium Risk') || 0, color: '#F59E0B' },
    { name: 'Low Risk', value: severityMap.get('Low Risk') || 0, color: '#10B981' },
    { name: 'Unknown', value: severityMap.get('Unknown') || 0, color: '#64748B' },
  ];

  const allInvRows = db
    .prepare(
      `SELECT id, domain, submitted_url, risk_score, risk_level, review_status, is_sample, created_at,
              domain_info_json, security_analysis_json, ai_analysis_json, matched_complaints_json
       FROM investigations
       ORDER BY COALESCE(risk_score, 0) DESC, created_at DESC`
    )
    .all();

  const highRiskDomains = allInvRows
    .filter((row) => row.risk_level === 'High Risk' || row.risk_level === 'Medium Risk')
    .slice(0, 8)
    .map((row) => ({
      id: row.id,
      domain: row.domain,
      submitted_url: row.submitted_url,
      risk_score: row.risk_score,
      risk_level: row.risk_level,
      review_status: row.review_status,
      is_sample: Boolean(row.is_sample),
      created_at: row.created_at,
      matchedComplaintsCount: JSON.parse(row.matched_complaints_json || '[]').length,
    }));

  // Spotlight top risk investigation with real AI summary & payment risk if available
  const topRow = allInvRows[0] || null;
  let spotlightCase = null;
  if (topRow) {
    const ai = JSON.parse(topRow.ai_analysis_json || '{}');
    const di = JSON.parse(topRow.domain_info_json || '{}');
    const payRow = db
      .prepare('SELECT payment_risk_percent, flags_count FROM payment_intelligence WHERE investigation_id = ?')
      .get(topRow.id);
    const topSign = ai.warningSigns?.[0];
    spotlightCase = {
      id: topRow.id,
      domain: topRow.domain,
      risk_score: topRow.risk_score,
      risk_level: topRow.risk_level,
      review_status: topRow.review_status,
      fraud_type: topSign?.factor || 'Threat Assessment',
      key_reason: topSign?.detail || ai.executiveSummary || 'Awaiting detailed findings.',
      warnings_count: Array.isArray(ai.warningSigns) ? ai.warningSigns.length : 0,
      domain_age_label: di.domainAgeLabel || 'Data unavailable',
      payment_risk_percent: payRow ? payRow.payment_risk_percent : null,
      payment_flags_count: payRow ? payRow.flags_count : null,
      confidence: ai.confidence || 'Medium',
      model_used: ai.modelUsed || 'TrustLens Explainable Engine',
    };
  }

  // Hosting country distribution from real investigations for Threat Activity Map
  const countryCounts = new Map();
  for (const row of allInvRows) {
    try {
      const sec = JSON.parse(row.security_analysis_json || '{}');
      const cc = String(sec?.hostingInfo?.country || '').trim().toUpperCase();
      if (cc && cc.length === 2 && cc !== 'NA') {
        const entry = countryCounts.get(cc) || { country: cc, count: 0, highRisk: 0 };
        entry.count += 1;
        if (row.risk_level === 'High Risk') entry.highRisk += 1;
        countryCounts.set(cc, entry);
      }
    } catch {
      // ignore malformed JSON
    }
  }
  const hostingCountries = Array.from(countryCounts.values()).sort((a, b) => b.count - a.count);

  // Pending review alerts for header notification bell
  const pendingAlerts = allInvRows
    .filter((r) => r.review_status === 'Pending Human Review')
    .slice(0, 6)
    .map((r) => ({
      id: r.id,
      domain: r.domain,
      risk_level: r.risk_level,
      risk_score: r.risk_score,
      created_at: r.created_at,
    }));

  // Daily trend computed from real investigation & complaint timestamps
  const daysBack = Math.min(90, Math.max(7, Number(req.query.days) || 7));
  const now = new Date();
  const buckets = [];
  const bucketMap = new Map();
  for (let i = daysBack - 1; i >= 0; i--) {
    const d = new Date(now);
    d.setHours(0, 0, 0, 0);
    d.setDate(d.getDate() - i);
    const key = d.toISOString().slice(0, 10);
    const label = d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    const entry = { date: key, label, total: 0, highRisk: 0 };
    buckets.push(entry);
    bucketMap.set(key, entry);
  }
  for (const row of allInvRows) {
    const key = String(row.created_at || '').slice(0, 10);
    const b = bucketMap.get(key);
    if (b) {
      b.total += 1;
      if (row.risk_level === 'High Risk' || row.risk_level === 'Medium Risk') b.highRisk += 1;
    }
  }
  const compDates = db.prepare('SELECT reported_at, created_at FROM complaints').all();
  for (const c of compDates) {
    const key = String(c.reported_at || c.created_at || '').slice(0, 10);
    const b = bucketMap.get(key);
    if (b) b.total += 1;
  }

  const recentActivities = db
    .prepare(
      'SELECT id, action_type, target, summary, severity, created_at FROM activity_logs ORDER BY created_at DESC, id DESC LIMIT 10'
    )
    .all();

  const indicatorBreakdown = db
    .prepare(
      'SELECT indicator_type as type, COUNT(DISTINCT normalized_value) as count FROM indicators GROUP BY indicator_type ORDER BY count DESC'
    )
    .all();

  res.json({
    kpis: {
      totalWebsites,
      suspiciousWebsites,
      highRiskCount,
      lowRiskCount,
      pendingReviewCount,
      maliciousIndicators,
      urlsDomainsCount,
      totalComplaints,
    },
    severityDistribution,
    highRiskDomains,
    recentActivities,
    indicatorBreakdown,
    hostingCountries,
    spotlightCase,
    pendingAlerts,
    dailyTrend: buckets,
  });
});

export default router;
