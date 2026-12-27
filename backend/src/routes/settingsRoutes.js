import express from 'express';
import { getIntegrationStatus } from '../config/env.js';
import { seedIllustrativeData } from '../db/seed.js';
import { logActivity } from '../db/database.js';
import { getScoringRules, saveScoringRules, recalculateAllRiskScores } from '../services/rulesService.js';

const router = express.Router();

router.get('/', (req, res) => {
  const raw = getIntegrationStatus();
  const integrations = {
    rdap: raw.rdap,
    dns: raw.dns,
    tlsHttp: raw.tlsHttp,
    virusTotal: raw.virusTotal,
    urlScan: raw.urlScan,
    aiEngine: {
      name: 'Explainable Risk Scoring Engine',
      configured: true,
      mode: 'rules-engine',
      detail: 'Weighted rule & evidence scoring active with live configurable weights and thresholds.',
    },
  };

  res.json({
    integrations,
    rules: getScoringRules(),
    safetyPolicy: {
      passiveReadOnly: true,
      noFormSubmission: true,
      noAutoBlocking: true,
      evidenceHashing: 'SHA-256',
      humanReviewRequired: true,
    },
  });
});

router.get('/rules', (req, res) => {
  res.json({ rules: getScoringRules() });
});

router.put('/rules', (req, res) => {
  try {
    const saved = saveScoringRules(req.body || {});
    let recalc = null;
    if (req.body?.recalculate !== false) {
      recalc = recalculateAllRiskScores();
    }
    logActivity(
      'rules_update',
      'Scoring Rules',
      `Updated scoring rules & thresholds (Medium ≥ ${saved.thresholds.mediumMin}, High ≥ ${saved.thresholds.highMin})${recalc ? ` and recalculated ${recalc.updatedInvestigations} investigation(s)` : ''}.`,
      'info'
    );
    res.json({ ok: true, rules: saved, recalculated: recalc });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Failed to save scoring rules' });
  }
});

router.post('/rules/recalculate', (req, res) => {
  try {
    const result = recalculateAllRiskScores();
    logActivity(
      'rules_recalculate',
      'Risk Recalculation',
      `Recalculated Risk % across ${result.updatedInvestigations} investigation(s) and ${result.updatedPayments} payment scan(s).`,
      'info'
    );
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Recalculation failed' });
  }
});

router.post('/reset-sample-data', (req, res) => {
  const result = seedIllustrativeData({ force: true });
  logActivity('system', 'Sample Dataset', 'Reset database to clean illustrative sample investigation & complaint records.', 'info');
  res.json({ ok: true, ...result });
});

export default router;
