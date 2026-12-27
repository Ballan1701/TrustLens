import express from 'express';
import crypto from 'crypto';
import dns from 'dns/promises';
import fs from 'fs';
import path from 'path';
import multer from 'multer';
import XLSX from 'xlsx';
import { getDb, logActivity } from '../db/database.js';
import { normalizeTarget } from '../services/urlUtils.js';
import { lookupDnsAndIp } from '../services/dnsService.js';
import { lookupRdap } from '../services/rdapService.js';
import { inspectSslCertificate } from '../services/sslService.js';
import { inspectPassiveHttp } from '../services/passiveHttpService.js';
import { lookupVirusTotal } from '../services/virusTotalService.js';
import { lookupUrlScan } from '../services/urlScanService.js';
import { analyzeThreatEvidence, FRAUD_CATEGORIES, classifyFraudCategoryHeuristic } from '../services/aiAnalysisService.js';
import { buildInvestigationPdfBuffer } from '../services/pdfReportService.js';
import { buildSec79NoticePdf, buildSec79NoticeDocx } from '../services/noticeService.js';
import { captureForensicScreenshot, SCREENSHOT_DIR } from '../services/screenshotService.js';
import { analyzePaymentIntelligence } from '../services/paymentIntelligenceService.js';
import {
  UPLOADS_DIR,
  MAX_UPLOAD_BYTES,
  saveUploadedEvidence,
  listUploadedEvidence,
} from '../services/evidenceUploadService.js';

const router = express.Router();
const evidenceUpload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

function formatPaymentRow(row) {
  if (!row) return null;
  return {
    investigation_id: row.investigation_id,
    payment_mode: row.payment_mode,
    detected_modes: JSON.parse(row.detected_modes_json || '[]'),
    artifacts: JSON.parse(row.artifacts_json || '{}'),
    gateway_identified: row.gateway_identified,
    gateway_domain: row.gateway_domain,
    beneficiary_visible: row.beneficiary_visible,
    anonymous_payment_indicator: row.anonymous_payment_indicator,
    suspicious_payment_indicator: row.suspicious_payment_indicator,
    illegal_unauthorised_gateway_indicator: row.illegal_unauthorised_gateway_indicator,
    flags_count: row.flags_count,
    total_flags_evaluated: row.total_flags_evaluated,
    triggered_flags: JSON.parse(row.triggered_flags_json || '[]'),
    payment_risk_percent: row.payment_risk_percent,
    ai_explanation: row.ai_explanation || '',
    human_verification_status: row.human_verification_status,
    weights_used: JSON.parse(row.weights_used_json || '{}'),
    scanned_at: row.scanned_at,
  };
}

function savePaymentIntelligence(db, investigationId, pi) {
  db.prepare(`
    INSERT OR REPLACE INTO payment_intelligence (
      investigation_id, payment_mode, detected_modes_json, artifacts_json,
      gateway_identified, gateway_domain, beneficiary_visible,
      anonymous_payment_indicator, suspicious_payment_indicator,
      illegal_unauthorised_gateway_indicator, flags_count, total_flags_evaluated,
      triggered_flags_json, payment_risk_percent, ai_explanation,
      human_verification_status, weights_used_json, scanned_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    investigationId,
    pi.payment_mode,
    JSON.stringify(pi.detected_modes || []),
    JSON.stringify(pi.artifacts || {}),
    pi.gateway_identified,
    pi.gateway_domain,
    pi.beneficiary_visible,
    pi.anonymous_payment_indicator,
    pi.suspicious_payment_indicator,
    pi.illegal_unauthorised_gateway_indicator,
    pi.flags_count,
    pi.total_flags_evaluated || 16,
    JSON.stringify(pi.triggered_flags || []),
    pi.payment_risk_percent,
    pi.ai_explanation || '',
    pi.human_verification_status,
    JSON.stringify(pi.weights_used || {}),
    pi.scanned_at
  );
}

function formatCaptureRow(row) {
  if (!row) return null;
  return {
    id: row.id,
    investigation_id: row.investigation_id,
    submitted_url: row.submitted_url,
    status: row.status,
    final_url: row.final_url || '',
    http_status: row.http_status,
    page_title: row.page_title || '',
    redirect_chain: JSON.parse(row.redirect_chain_json || '[]'),
    screenshot_filename: row.screenshot_filename || '',
    screenshot_path: row.screenshot_path || '',
    screenshot_sha256: row.screenshot_sha256 || '',
    screenshot_size_bytes: row.screenshot_size_bytes || 0,
    failure_category: row.failure_category || '',
    failure_reason: row.failure_reason || '',
    capture_duration_ms: row.capture_duration_ms || 0,
    browser_engine: row.browser_engine || 'playwright-core',
    safety_notes: row.safety_notes || '',
    captured_at: row.captured_at,
  };
}

function getLatestCapture(db, investigationId) {
  const row = db
    .prepare(
      'SELECT * FROM forensic_captures WHERE investigation_id = ? ORDER BY captured_at DESC LIMIT 1'
    )
    .get(investigationId);
  return formatCaptureRow(row);
}

function formatInvestigationRow(row, db = null) {
  if (!row) return null;
  const activeDb = db || getDb();
  const forensicCapture = getLatestCapture(activeDb, row.id);
  const paymentRow = activeDb
    .prepare('SELECT * FROM payment_intelligence WHERE investigation_id = ?')
    .get(row.id);
  const domainInfo = JSON.parse(row.domain_info_json);
  const securityAnalysis = JSON.parse(row.security_analysis_json);
  const aiAnalysis = JSON.parse(row.ai_analysis_json);
  const fraudCategory =
    row.fraud_category ||
    aiAnalysis.fraudCategory ||
    classifyFraudCategoryHeuristic({
      domain: row.domain,
      url: row.submitted_url,
      pageTitle: securityAnalysis.pageTitle || '',
      riskLevel: row.risk_level,
      warningSigns: aiAnalysis.warningSigns || [],
    });

  return {
    id: row.id,
    submitted_url: row.submitted_url,
    domain: row.domain,
    status: row.status,
    is_sample: Boolean(row.is_sample),
    risk_score: row.risk_score,
    risk_level: row.risk_level,
    fraud_category: fraudCategory,
    verified_category: row.verified_category || '',
    verification_decision: row.verification_decision || 'Pending',
    confirmed_flags: JSON.parse(row.confirmed_flags_json || '[]'),
    reviewed_at: row.reviewed_at || '',
    review_status: row.review_status,
    reviewer_notes: row.reviewer_notes || '',
    evidence_hash: row.evidence_hash,
    created_at: row.created_at,
    domain_info: domainInfo,
    security_analysis: securityAnalysis,
    external_apis: JSON.parse(row.external_apis_json),
    ai_analysis: aiAnalysis,
    matched_complaints: JSON.parse(row.matched_complaints_json),
    forensic_capture: forensicCapture,
    payment_intelligence: formatPaymentRow(paymentRow),
    evidence_uploads: listUploadedEvidence('investigation', row.id),
    rescan_logs: activeDb
      .prepare('SELECT * FROM rescan_logs WHERE investigation_id = ? ORDER BY scanned_at DESC LIMIT 10')
      .all(row.id)
      .map((r) => ({
        ...r,
        has_changes: Boolean(r.has_changes),
        changes: JSON.parse(r.changes_json || '[]'),
        previous_snapshot: JSON.parse(r.previous_snapshot_json || '{}'),
        current_snapshot: JSON.parse(r.current_snapshot_json || '{}'),
      })),
  };
}

// List the 21 standard website/fraud categories
router.get('/meta/categories', (req, res) => {
  res.json({ categories: FRAUD_CATEGORIES });
});

// Export all investigations / reports as XLSX, CSV, or JSON
router.get('/export', (req, res) => {
  const db = getDb();
  const format = String(req.query.format || 'xlsx').toLowerCase();
  const rows = db.prepare('SELECT * FROM investigations ORDER BY created_at DESC').all().map((r) => formatInvestigationRow(r, db));

  const flatRows = rows.map((inv) => ({
    'Investigation ID': inv.id,
    Domain: inv.domain,
    'Submitted URL': inv.submitted_url,
    'Risk Score': inv.risk_score ?? 'Unknown',
    'Risk Level': inv.risk_level,
    'AI Fraud Category': inv.fraud_category,
    'Verified Category': inv.verified_category || 'Pending',
    'Verification Decision': inv.verification_decision,
    'Review Status': inv.review_status,
    'Payment Risk %': inv.payment_intelligence?.payment_risk_percent ?? 'N/A',
    'Payment Mode': inv.payment_intelligence?.payment_mode ?? 'N/A',
    'Screenshot SHA-256': inv.forensic_capture?.screenshot_sha256 ?? 'None',
    'Reviewer Remarks': inv.reviewer_notes || '',
    'Created At (UTC)': inv.created_at,
  }));

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="trustlens_investigations.json"');
    return res.send(JSON.stringify({ exportedAt: new Date().toISOString(), count: flatRows.length, investigations: flatRows }, null, 2));
  }

  if (format === 'csv') {
    const headers = Object.keys(flatRows[0] || { 'Investigation ID': '' });
    const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
    const lines = [headers.join(','), ...flatRows.map((row) => headers.map((h) => esc(row[h])).join(','))];
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', 'attachment; filename="trustlens_investigations.csv"');
    return res.send(lines.join('\n'));
  }

  const wb = XLSX.utils.book_new();
  const ws = XLSX.utils.json_to_sheet(flatRows);
  XLSX.utils.book_append_sheet(wb, ws, 'Investigations');
  const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
  res.setHeader(
    'Content-Type',
    'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
  );
  res.setHeader('Content-Disposition', 'attachment; filename="trustlens_investigations.xlsx"');
  return res.send(buf);
});

// List all saved investigations
router.get('/', (req, res) => {
  const db = getDb();
  const rows = db
    .prepare('SELECT * FROM investigations ORDER BY created_at DESC')
    .all()
    .map((r) => formatInvestigationRow(r, db));
  res.json({ investigations: rows });
});

// Get single investigation with full linked complaint records
router.get('/:id', (req, res) => {
  const db = getDb();
  const row = db.prepare('SELECT * FROM investigations WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Investigation not found' });

  const formatted = formatInvestigationRow(row);
  let complaintDetails = [];
  if (formatted.matched_complaints.length > 0) {
    const placeholders = formatted.matched_complaints.map(() => '?').join(',');
    complaintDetails = db
      .prepare(`SELECT * FROM complaints WHERE id IN (${placeholders})`)
      .all(...formatted.matched_complaints);
  }

  res.json({ investigation: formatted, complaintDetails });
});

// Update human investigator verification workflow (decision, category, confirmed red flags, remarks)
router.patch('/:id/review', (req, res) => {
  const db = getDb();
  const {
    review_status,
    reviewer_notes,
    verification_decision,
    verified_category,
    confirmed_flags,
  } = req.body || {};

  const allowedDecisions = [
    'Pending',
    'Accepted',
    'Rejected',
    'Modified',
    'Requires Further Examination',
    'Benign/False Positive',
  ];
  const allowedReviewStatuses = [
    'Pending Human Review',
    'Reviewed',
    'Escalated for Takedown',
    'Cleared / Benign',
    'Requires Further Examination',
  ];

  const existing = db.prepare('SELECT id, domain, review_status, verification_decision, verified_category, confirmed_flags_json, reviewer_notes FROM investigations WHERE id = ?').get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Investigation not found' });

  const nextDecision = verification_decision ?? existing.verification_decision ?? 'Pending';
  if (!allowedDecisions.includes(nextDecision)) {
    return res.status(400).json({ error: 'Invalid verification decision' });
  }

  let nextCategory = verified_category !== undefined ? String(verified_category).trim() : (existing.verified_category || '');
  if (nextCategory && !FRAUD_CATEGORIES.includes(nextCategory)) {
    return res.status(400).json({ error: 'Invalid fraud category. Must be one of the 21 standard categories.' });
  }

  const nextConfirmedFlags = Array.isArray(confirmed_flags)
    ? [...new Set(confirmed_flags.map((f) => String(f).trim()).filter(Boolean))]
    : JSON.parse(existing.confirmed_flags_json || '[]');

  let nextReviewStatus = review_status || existing.review_status;
  if (!allowedReviewStatuses.includes(nextReviewStatus)) {
    if (nextDecision === 'Benign/False Positive') nextReviewStatus = 'Cleared / Benign';
    else if (nextDecision === 'Requires Further Examination') nextReviewStatus = 'Requires Further Examination';
    else if (['Accepted', 'Rejected', 'Modified'].includes(nextDecision)) nextReviewStatus = 'Reviewed';
    else nextReviewStatus = 'Pending Human Review';
  } else if (verification_decision && !review_status) {
    if (nextDecision === 'Benign/False Positive') nextReviewStatus = 'Cleared / Benign';
    else if (nextDecision === 'Requires Further Examination') nextReviewStatus = 'Requires Further Examination';
    else if (['Accepted', 'Rejected', 'Modified'].includes(nextDecision)) nextReviewStatus = 'Reviewed';
  }

  const nextNotes = reviewer_notes !== undefined ? String(reviewer_notes).slice(0, 2000) : (existing.reviewer_notes || '');
  const reviewedAt = new Date().toISOString();

  db.prepare(`
    UPDATE investigations
    SET review_status = ?, reviewer_notes = ?, verification_decision = ?,
        verified_category = ?, confirmed_flags_json = ?, reviewed_at = ?
    WHERE id = ?
  `).run(
    nextReviewStatus,
    nextNotes,
    nextDecision,
    nextCategory,
    JSON.stringify(nextConfirmedFlags),
    reviewedAt,
    req.params.id
  );

  logActivity(
    'review',
    existing.domain,
    `Analyst set ${req.params.id} decision to "${nextDecision}"${nextCategory ? ` (${nextCategory})` : ''}, ${nextConfirmedFlags.length} flag(s) confirmed.`,
    'info'
  );

  res.json({
    ok: true,
    review_status: nextReviewStatus,
    reviewer_notes: nextNotes,
    verification_decision: nextDecision,
    verified_category: nextCategory,
    confirmed_flags: nextConfirmedFlags,
    reviewed_at: reviewedAt,
  });
});

// Download PDF Investigation Report
router.get('/:id/pdf', async (req, res) => {
  try {
    const db = getDb();
    const row = db.prepare('SELECT * FROM investigations WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ error: 'Investigation not found' });

    const inv = formatInvestigationRow(row, db);
    const pdfBuffer = await buildInvestigationPdfBuffer(inv);

    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader('Content-Disposition', `attachment; filename="TrustLens-Report-${inv.id}.pdf"`);
    res.send(pdfBuffer);
  } catch (err) {
    res.status(500).json({ error: `Failed to generate PDF report: ${err.message}` });
  }
});

// Download Draft Section 79(3)(b) IT Act Notice (DOCX or PDF)
router.get('/:id/notice', async (req, res) => {
  try {
    const db = getDb();
    const row = db.prepare('SELECT * FROM investigations WHERE id = ?').get(req.params.id);
    if (!row) return res.status(404).json({ error: 'Investigation not found' });

    const inv = formatInvestigationRow(row, db);
    const format = String(req.query.format || 'pdf').toLowerCase();

    if (format === 'docx') {
      const docxBuffer = await buildSec79NoticeDocx(inv);
      res.setHeader(
        'Content-Type',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
      );
      res.setHeader(
        'Content-Disposition',
        `attachment; filename="DRAFT-Sec79-3b-Notice-${inv.id}.docx"`
      );
      logActivity('notice_draft', inv.domain, `Generated Draft Sec 79(3)(b) DOCX notice for ${inv.id}.`, 'info');
      return res.send(docxBuffer);
    }

    const pdfBuffer = await buildSec79NoticePdf(inv);
    res.setHeader('Content-Type', 'application/pdf');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="DRAFT-Sec79-3b-Notice-${inv.id}.pdf"`
    );
    logActivity('notice_draft', inv.domain, `Generated Draft Sec 79(3)(b) PDF notice for ${inv.id}.`, 'info');
    return res.send(pdfBuffer);
  } catch (err) {
    return res.status(500).json({ error: `Failed to generate Sec 79(3)(b) notice: ${err.message}` });
  }
});

// Controlled forensic screenshot capture (read-only headless browser)
router.post('/:id/capture', async (req, res) => {
  try {
    const db = getDb();
    const invRow = db.prepare('SELECT id, submitted_url, domain FROM investigations WHERE id = ?').get(req.params.id);
    if (!invRow) return res.status(404).json({ error: 'Investigation not found' });

    const targetUrl = req.body?.url || invRow.submitted_url;
    const capture = await captureForensicScreenshot(invRow.id, targetUrl);

    db.prepare(`
      INSERT INTO forensic_captures (
        id, investigation_id, submitted_url, status, final_url, http_status, page_title,
        redirect_chain_json, screenshot_filename, screenshot_path, screenshot_sha256,
        screenshot_size_bytes, failure_category, failure_reason, capture_duration_ms,
        browser_engine, safety_notes, captured_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(
      capture.id,
      capture.investigation_id,
      capture.submitted_url,
      capture.status,
      capture.final_url,
      capture.http_status,
      capture.page_title,
      JSON.stringify(capture.redirect_chain || []),
      capture.screenshot_filename,
      capture.screenshot_path,
      capture.screenshot_sha256,
      capture.screenshot_size_bytes,
      capture.failure_category,
      capture.failure_reason,
      capture.capture_duration_ms,
      capture.browser_engine,
      capture.safety_notes,
      capture.captured_at
    );

    const logSeverity = capture.status === 'captured' ? 'info' : capture.status === 'partial' ? 'medium' : 'high';
    const logSummary =
      capture.status === 'captured'
        ? `Captured forensic screenshot ${capture.id} for ${invRow.domain} (HTTP ${capture.http_status ?? 'N/A'}, SHA-256 ${capture.screenshot_sha256.slice(0, 12)}...).`
        : capture.status === 'partial'
        ? `Partial forensic capture ${capture.id} for ${invRow.domain}: ${capture.failure_category} — ${capture.failure_reason}`
        : `Forensic capture failed for ${invRow.domain}: ${capture.failure_category} — ${capture.failure_reason}`;
    logActivity('forensic_capture', invRow.domain, logSummary, logSeverity);

    res.json({ ok: true, capture });
  } catch (err) {
    res.status(500).json({ error: `Forensic capture error: ${err.message}` });
  }
});

// Serve saved PNG screenshot safely (prevents path traversal)
router.get('/:id/screenshot', (req, res) => {
  const db = getDb();
  const capture = getLatestCapture(db, req.params.id);
  if (!capture || !capture.screenshot_filename) {
    return res.status(404).json({ error: 'No forensic screenshot available for this investigation.' });
  }

  const safeName = path.basename(capture.screenshot_filename);
  const fullPath = path.resolve(SCREENSHOT_DIR, safeName);
  if (!fullPath.startsWith(SCREENSHOT_DIR) || !fs.existsSync(fullPath)) {
    return res.status(404).json({ error: 'Screenshot file not found on disk.' });
  }

  res.setHeader('Content-Type', 'image/png');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Evidence-SHA256', capture.screenshot_sha256);
  res.sendFile(fullPath);
});

// List manual evidence attachments for an investigation
router.get('/:id/evidence', (req, res) => {
  res.json({ evidence: listUploadedEvidence('investigation', req.params.id) });
});

// Upload manual evidence (CSV, XLSX, PDF, PNG/JPG, TXT) attached to a case
router.post('/:id/evidence/upload', (req, res) => {
  evidenceUpload.single('file')(req, res, (multerErr) => {
    try {
      if (multerErr) {
        return res.status(400).json({
          error:
            multerErr.code === 'LIMIT_FILE_SIZE'
              ? `File exceeds the ${MAX_UPLOAD_BYTES / (1024 * 1024)} MB limit.`
              : multerErr.message,
        });
      }
      const db = getDb();
      const inv = db.prepare('SELECT id, domain FROM investigations WHERE id = ?').get(req.params.id);
      if (!inv) return res.status(404).json({ error: 'Investigation not found' });
      if (!req.file) {
        return res.status(400).json({
          error: 'Please select a CSV, XLSX, PDF, PNG/JPG, or TXT file to attach.',
        });
      }

      const uploaded = saveUploadedEvidence({
        file: req.file,
        scope: 'investigation',
        entityId: inv.id,
        notes: req.body?.notes || '',
        status: 'attached',
      });

      logActivity(
        'evidence_upload',
        inv.domain,
        `Attached manual evidence "${uploaded.original_filename}" to ${inv.id} (SHA-256 ${uploaded.sha256_hash.slice(0, 12)}...).`,
        'info'
      );

      res.json({ ok: true, evidence: uploaded });
    } catch (err) {
      res.status(400).json({ error: err.message || 'Evidence upload failed' });
    }
  });
});

// Download / preview an attached evidence file safely
router.get('/:id/evidence/:evidenceId/file', (req, res) => {
  const db = getDb();
  const row = db
    .prepare('SELECT * FROM evidence_uploads WHERE id = ? AND scope = ? AND entity_id = ?')
    .get(req.params.evidenceId, 'investigation', req.params.id);
  if (!row) return res.status(404).json({ error: 'Evidence file not found.' });

  const safeName = path.basename(row.stored_filename);
  const fullPath = path.resolve(UPLOADS_DIR, safeName);
  if (!fullPath.startsWith(UPLOADS_DIR) || !fs.existsSync(fullPath)) {
    return res.status(404).json({ error: 'Evidence file missing from disk.' });
  }

  res.setHeader('Content-Type', row.mime_type || 'application/octet-stream');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Evidence-SHA256', row.sha256_hash);
  res.setHeader(
    'Content-Disposition',
    `${['.png', '.jpg', '.jpeg', '.pdf'].includes(row.file_ext) ? 'inline' : 'attachment'}; filename="${row.original_filename.replace(/"/g, '')}"`
  );
  res.sendFile(fullPath);
});

// Run or re-run passive payment mode & 16 red-flag scanner
router.post('/:id/scan-payments', async (req, res) => {
  try {
    const db = getDb();
    const invRow = db.prepare('SELECT * FROM investigations WHERE id = ?').get(req.params.id);
    if (!invRow) return res.status(404).json({ error: 'Investigation not found' });

    const domainInfo = JSON.parse(invRow.domain_info_json || '{}');
    const securityAnalysis = JSON.parse(invRow.security_analysis_json || '{}');

    let html = '';
    let httpsAvailable = Boolean(securityAnalysis.httpsAvailable);
    let crossDomainRedirect = Boolean(securityAnalysis.crossDomainRedirect);

    if (typeof req.body?.html === 'string') {
      html = req.body.html;
    } else {
      const httpData = await inspectPassiveHttp(invRow.submitted_url);
      html = httpData._rawHtml || '';
      crossDomainRedirect = Boolean(httpData.crossDomainRedirect);
    }

    const pi = analyzePaymentIntelligence({
      html,
      url: invRow.submitted_url,
      domain: invRow.domain,
      httpsAvailable,
      crossDomainRedirect,
      domainAgeDays: domainInfo.domainAgeDays ?? null,
      customWeights: req.body?.weights || {},
    });

    savePaymentIntelligence(db, invRow.id, pi);
    logActivity(
      'payment_scan',
      invRow.domain,
      `Payment scan on ${invRow.id}: ${pi.payment_mode} (${pi.flags_count}/16 flags, risk ${pi.payment_risk_percent}%).`,
      pi.payment_risk_percent >= 65 ? 'high' : pi.payment_risk_percent >= 35 ? 'medium' : 'info'
    );

    res.json({ ok: true, payment_intelligence: pi });
  } catch (err) {
    res.status(500).json({ error: `Payment intelligence scan failed: ${err.message}` });
  }
});

// Update human verification status on payment intelligence
router.patch('/:id/payment-verification', (req, res) => {
  const db = getDb();
  const { human_verification_status } = req.body || {};
  const allowed = [
    'Pending Human Verification',
    'Verified Safe',
    'Confirmed Suspicious',
    'Escalated to NPCI/Bank',
    'No Payment Signals',
  ];
  if (!allowed.includes(human_verification_status)) {
    return res.status(400).json({ error: 'Invalid payment verification status' });
  }
  const existing = db
    .prepare('SELECT investigation_id FROM payment_intelligence WHERE investigation_id = ?')
    .get(req.params.id);
  if (!existing) return res.status(404).json({ error: 'Payment intelligence record not found.' });

  db.prepare('UPDATE payment_intelligence SET human_verification_status = ? WHERE investigation_id = ?').run(
    human_verification_status,
    req.params.id
  );
  res.json({ ok: true, human_verification_status });
});

// Periodic / On-Demand "Re-scan & Check Changes" endpoint comparing IP, DNS, SSL, HTTP status & payment identifiers
router.post('/:id/rescan', async (req, res) => {
  try {
    const db = getDb();
    const invRow = db.prepare('SELECT * FROM investigations WHERE id = ?').get(req.params.id);
    if (!invRow) return res.status(404).json({ error: 'Investigation not found' });

    const prevDomainInfo = JSON.parse(invRow.domain_info_json || '{}');
    const prevSec = JSON.parse(invRow.security_analysis_json || '{}');
    const prevPayRow = db
      .prepare('SELECT * FROM payment_intelligence WHERE investigation_id = ?')
      .get(invRow.id);
    const prevPay = formatPaymentRow(prevPayRow);

    const target = normalizeTarget(invRow.submitted_url);
    const [dnsData, sslData, httpData] = await Promise.all([
      lookupDnsAndIp(target.hostname),
      inspectSslCertificate(target.hostname),
      inspectPassiveHttp(target.submittedUrl),
    ]);

    const newPayment = analyzePaymentIntelligence({
      html: httpData._rawHtml || '',
      url: httpData.finalUrl || target.submittedUrl,
      domain: target.hostname,
      httpsAvailable: Boolean(sslData.httpsAvailable),
      crossDomainRedirect: Boolean(httpData.crossDomainRedirect),
      domainAgeDays: prevDomainInfo.domainAgeDays ?? null,
    });

    const prevSnapshot = {
      ips: [...(prevDomainInfo.ipAddresses || [])].sort(),
      dns_mx: [...(prevDomainInfo.dnsRecords?.MX || [])].sort(),
      dns_ns: [...(prevDomainInfo.nameservers || prevDomainInfo.dnsRecords?.NS || [])].sort(),
      dns_txt_count: (prevDomainInfo.dnsRecords?.TXT || []).length,
      ssl_issuer: prevSec.sslIssuer || 'Data unavailable',
      ssl_valid_to: prevSec.sslValidTo || 'Data unavailable',
      http_status: prevSec.httpStatus ?? null,
      payment_mode: prevPay?.payment_mode || 'None Detected',
      payment_upis: [...(prevPay?.artifacts?.upiIds || [])].sort(),
      payment_crypto: [...(prevPay?.artifacts?.cryptoAddresses || [])].sort(),
      payment_risk_percent: prevPay?.payment_risk_percent ?? 0,
    };

    const currentSnapshot = {
      ips: [...(dnsData.ipAddresses || [])].sort(),
      dns_mx: [...(dnsData.records?.MX || [])].sort(),
      dns_ns: [...(dnsData.records?.NS || [])].sort(),
      dns_txt_count: (dnsData.records?.TXT || []).length,
      ssl_issuer: sslData.sslIssuer || 'Data unavailable',
      ssl_valid_to: sslData.sslValidTo || 'Data unavailable',
      http_status: httpData.httpStatus ?? null,
      payment_mode: newPayment.payment_mode || 'None Detected',
      payment_upis: [...(newPayment.artifacts?.upiIds || [])].sort(),
      payment_crypto: [...(newPayment.artifacts?.cryptoAddresses || [])].sort(),
      payment_risk_percent: newPayment.payment_risk_percent ?? 0,
    };

    const changes = [];
    const compare = (field, prevVal, currVal) => {
      const p = Array.isArray(prevVal) ? prevVal.join(', ') || 'None' : String(prevVal ?? 'None');
      const c = Array.isArray(currVal) ? currVal.join(', ') || 'None' : String(currVal ?? 'None');
      if (p !== c) {
        changes.push({ field, previous: p, current: c });
      }
    };

    compare('IP Address(es)', prevSnapshot.ips, currentSnapshot.ips);
    compare('DNS MX Records', prevSnapshot.dns_mx, currentSnapshot.dns_mx);
    compare('DNS Nameservers', prevSnapshot.dns_ns, currentSnapshot.dns_ns);
    compare('DNS TXT Count', prevSnapshot.dns_txt_count, currentSnapshot.dns_txt_count);
    compare('SSL Issuer', prevSnapshot.ssl_issuer, currentSnapshot.ssl_issuer);
    compare('SSL Valid Until', prevSnapshot.ssl_valid_to, currentSnapshot.ssl_valid_to);
    compare('HTTP Status', prevSnapshot.http_status, currentSnapshot.http_status);
    compare('Payment Mode', prevSnapshot.payment_mode, currentSnapshot.payment_mode);
    compare('Payment UPI IDs', prevSnapshot.payment_upis, currentSnapshot.payment_upis);
    compare('Payment Crypto Addresses', prevSnapshot.payment_crypto, currentSnapshot.payment_crypto);
    compare('Payment Risk %', prevSnapshot.payment_risk_percent, currentSnapshot.payment_risk_percent);

    const rescanId = `RSC-${Date.now()}-${Math.floor(100 + Math.random() * 900)}`;
    const scannedAt = new Date().toISOString();
    const hasChanges = changes.length > 0;

    db.prepare(`
      INSERT INTO rescan_logs (
        id, investigation_id, has_changes, changes_json, previous_snapshot_json, current_snapshot_json, scanned_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `).run(
      rescanId,
      invRow.id,
      hasChanges ? 1 : 0,
      JSON.stringify(changes),
      JSON.stringify(prevSnapshot),
      JSON.stringify(currentSnapshot),
      scannedAt
    );

    // Log alert when infrastructure / SSL / payment identifiers shift
    logActivity(
      'rescan_diff',
      invRow.domain,
      hasChanges
        ? `Re-scan detected ${changes.length} change(s) on ${invRow.id}: ${changes.map((c) => c.field).join(', ')}.`
        : `Re-scan completed on ${invRow.id}: no changes detected across IP, DNS, SSL, HTTP, or payment identifiers.`,
      hasChanges ? 'medium' : 'info'
    );

    res.json({
      ok: true,
      rescan: {
        id: rescanId,
        investigation_id: invRow.id,
        has_changes: hasChanges,
        changes,
        previous_snapshot: prevSnapshot,
        current_snapshot: currentSnapshot,
        scanned_at: scannedAt,
      },
    });
  } catch (err) {
    res.status(500).json({ error: `Re-scan failed: ${err.message}` });
  }
});

async function runPassiveInvestigation(url) {
  const target = normalizeTarget(url);
  const db = getDb();

  // Run passive lookups concurrently
  const [dnsData, rdapData, sslData, httpData, virusTotal, urlScan] = await Promise.all([
    lookupDnsAndIp(target.hostname),
    target.isIpLiteral
      ? Promise.resolve({
          status: 'unavailable',
          reason: 'Target is an IP literal; domain RDAP not applicable.',
          registrationDate: 'Data unavailable',
          expiryDate: 'Data unavailable',
          registrar: 'Data unavailable',
          nameservers: [],
          domainAgeDays: null,
          domainAgeLabel: 'Data unavailable',
        })
      : lookupRdap(target.registrableDomain),
    inspectSslCertificate(target.hostname),
    inspectPassiveHttp(target.submittedUrl),
    lookupVirusTotal(target.hostname),
    lookupUrlScan(target.hostname),
  ]);

  // Cross-reference Cybercrime Complaints DB (match domain, registrable domain, or resolved IP)
  const ipList = dnsData.ipAddresses || [];
  const lookupValues = [target.hostname, target.registrableDomain, ...ipList].map((v) => v.toLowerCase());
  const placeholders = lookupValues.map(() => '?').join(',');
  const matchedIndicatorRows = db
    .prepare(
      `SELECT DISTINCT source_id FROM indicators
       WHERE source_type = 'complaint' AND normalized_value IN (${placeholders})`
    )
    .all(...lookupValues);

  const matchedComplaintIds = matchedIndicatorRows.map((r) => r.source_id);
  let matchedComplaints = [];
  if (matchedComplaintIds.length > 0) {
    const cPlaceholders = matchedComplaintIds.map(() => '?').join(',');
    matchedComplaints = db
      .prepare(`SELECT * FROM complaints WHERE id IN (${cPlaceholders})`)
      .all(...matchedComplaintIds);
  }

  // Cross-reference shared infrastructure with other flagged investigations
  let sharedInfraInvestigations = [];
  if (ipList.length > 0) {
    const ipPlaceholders = ipList.map(() => '?').join(',');
    const sharedRows = db
      .prepare(
        `SELECT DISTINCT i.id, i.domain, i.risk_level, i.risk_score
         FROM indicators ind
         JOIN investigations i ON i.id = ind.source_id
         WHERE ind.source_type = 'investigation'
           AND ind.indicator_type = 'ip'
           AND ind.normalized_value IN (${ipPlaceholders})
           AND LOWER(i.domain) != ?
           AND i.risk_level IN ('High Risk', 'Medium Risk')`
      )
      .all(...ipList.map((i) => i.toLowerCase()), target.hostname);
    sharedInfraInvestigations = sharedRows;
  }

  // AI Threat Analysis
  const aiAnalysis = await analyzeThreatEvidence({
    target,
    dnsData,
    rdapData,
    sslData,
    httpData,
    virusTotal,
    urlScan,
    matchedComplaints,
    sharedInfraInvestigations,
  });

  const createdAt = new Date().toISOString();
  const invId = `INV-${new Date().getFullYear()}-${String(Math.floor(1000 + Math.random() * 9000))}`;

  const domainInfo = {
    domain: target.hostname,
    registrableDomain: target.registrableDomain,
    registrationDate: rdapData.registrationDate,
    expiryDate: rdapData.expiryDate,
    registrar: rdapData.registrar,
    nameservers: rdapData.nameservers?.length ? rdapData.nameservers : dnsData.records.NS,
    ipAddresses: dnsData.ipAddresses,
    dnsRecords: dnsData.records,
    reverseDns: dnsData.reverseDns,
    domainAgeDays: rdapData.domainAgeDays,
    domainAgeLabel: rdapData.domainAgeLabel,
    domainStatuses: rdapData.domainStatuses || [],
    dataSource: 'Live Passive Lookup',
  };

  const securityAnalysis = {
    httpsAvailable: sslData.httpsAvailable,
    sslStatus: sslData.sslStatus,
    sslIssuer: sslData.sslIssuer,
    sslSubject: sslData.sslSubject,
    sslValidFrom: sslData.sslValidFrom,
    sslValidTo: sslData.sslValidTo,
    tlsProtocol: sslData.protocol,
    domainReputation:
      virusTotal.status === 'live'
        ? `${virusTotal.malicious} malicious / ${virusTotal.suspicious} suspicious (VirusTotal)`
        : 'Data unavailable (VirusTotal not configured or unreachable)',
    blacklistDetections: virusTotal.malicious ?? 'Data unavailable',
    hostingInfo: dnsData.hostingInfo,
    redirects: httpData.redirects,
    finalUrl: httpData.finalUrl,
    httpStatus: httpData.httpStatus,
    pageTitle: httpData.pageTitle,
    crossDomainRedirect: httpData.crossDomainRedirect,
    externalScripts: httpData.externalScripts,
    suspiciousScripts: httpData.suspiciousScripts,
    securityHeaders: httpData.securityHeaders,
  };

  const externalApis = {
    rdap: { status: rdapData.status, reason: rdapData.reason, durationMs: rdapData.durationMs },
    dns: { status: dnsData.status, reason: dnsData.reason, durationMs: dnsData.durationMs },
    ssl: { status: sslData.status, reason: sslData.reason, durationMs: sslData.durationMs },
    http: { status: httpData.status, reason: httpData.reason, durationMs: httpData.durationMs },
    virusTotal,
    urlScan,
  };

  const evidenceHash = crypto
    .createHash('sha256')
    .update(JSON.stringify({ submittedUrl: target.submittedUrl, domainInfo, securityAnalysis, createdAt }))
    .digest('hex');

  db.prepare(`
    INSERT INTO investigations (
      id, submitted_url, domain, status, is_sample, risk_score, risk_level,
      fraud_category, verification_decision, review_status, reviewer_notes,
      evidence_hash, domain_info_json, security_analysis_json, external_apis_json,
      ai_analysis_json, matched_complaints_json, created_at
    ) VALUES (?, ?, ?, 'completed', 0, ?, ?, ?, 'Pending', 'Pending Human Review', '', ?, ?, ?, ?, ?, ?, ?)
  `).run(
    invId,
    target.submittedUrl,
    target.hostname,
    aiAnalysis.riskScore,
    aiAnalysis.riskLevel,
    aiAnalysis.fraudCategory || 'Suspicious–undetermined',
    evidenceHash,
    JSON.stringify(domainInfo),
    JSON.stringify(securityAnalysis),
    JSON.stringify(externalApis),
    JSON.stringify(aiAnalysis),
    JSON.stringify(matchedComplaintIds),
    createdAt
  );

  // Automatic passive Payment Mode & 16 Red-Flag analysis
  const paymentIntel = analyzePaymentIntelligence({
    html: httpData._rawHtml || '',
    url: httpData.finalUrl || target.submittedUrl,
    domain: target.hostname,
    httpsAvailable: Boolean(sslData.httpsAvailable),
    crossDomainRedirect: Boolean(httpData.crossDomainRedirect),
    domainAgeDays: rdapData.domainAgeDays ?? null,
  });
  savePaymentIntelligence(db, invId, paymentIntel);

  // Record domain, IPs, and any passively observed UPI handles into indicators for future correlation
  const insertInd = db.prepare(`
    INSERT OR REPLACE INTO indicators (
      id, indicator_type, value, normalized_value, source_type, source_id, risk_tag, context, is_sample, created_at
    ) VALUES (?, ?, ?, ?, 'investigation', ?, ?, ?, 0, ?)
  `);

  insertInd.run(
    `IND-${invId}-DOM`,
    'domain',
    target.hostname,
    target.hostname.toLowerCase(),
    invId,
    aiAnalysis.riskLevel,
    `Investigation ${invId} (${aiAnalysis.riskScore ?? 'N/A'}/100)`,
    createdAt
  );

  ipList.forEach((ip, idx) => {
    insertInd.run(
      `IND-${invId}-IP-${idx}`,
      'ip',
      ip,
      ip.toLowerCase(),
      invId,
      aiAnalysis.riskLevel,
      `Resolved IP for ${target.hostname}`,
      createdAt
    );
  });

  (httpData.extractedContactIndicators || []).forEach((ind, idx) => {
    insertInd.run(
      `IND-${invId}-OBS-${idx}`,
      ind.type,
      ind.value,
      ind.value.toLowerCase(),
      invId,
      'Observed',
      `Passively observed on ${target.hostname}`,
      createdAt
    );
  });

  const severity =
    aiAnalysis.riskLevel === 'High Risk' ? 'high' : aiAnalysis.riskLevel === 'Medium Risk' ? 'medium' : 'info';
  logActivity(
    'investigation',
    target.hostname,
    `Completed live passive scan ${invId} — Score: ${aiAnalysis.riskScore ?? 'Unknown'} (${aiAnalysis.riskLevel}).`,
    severity
  );

  const saved = db.prepare('SELECT * FROM investigations WHERE id = ?').get(invId);
  return {
    investigation: formatInvestigationRow(saved),
    complaintDetails: matchedComplaints,
  };
}

// Run live passive website & domain investigation
router.post('/analyze', async (req, res) => {
  try {
    const { url } = req.body || {};
    const result = await runPassiveInvestigation(url);
    res.json(result);
  } catch (err) {
    res.status(400).json({ error: err.message || 'Unable to analyze submitted URL' });
  }
});

// Batch passive scan (up to 6 URLs/domains)
router.post('/batch-analyze', async (req, res) => {
  try {
    const { urls } = req.body || {};
    if (!Array.isArray(urls) || urls.length === 0) {
      return res.status(400).json({ error: 'Provide an array of URLs or domains.' });
    }
    const cleanList = urls.map((u) => String(u || '').trim()).filter(Boolean).slice(0, 6);
    if (cleanList.length === 0) {
      return res.status(400).json({ error: 'No valid URLs provided.' });
    }

    const results = [];
    for (const rawUrl of cleanList) {
      try {
        const out = await runPassiveInvestigation(rawUrl);
        results.push({ ok: true, url: rawUrl, investigation: out.investigation });
      } catch (err) {
        results.push({ ok: false, url: rawUrl, error: err.message });
      }
    }
    res.json({ results });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Batch scan failed' });
  }
});

// Proactive Brand Lookalike / Typosquatting Radar (passive DNS + Complaint DB check)
router.post('/lookalike-radar', async (req, res) => {
  try {
    const { brand } = req.body || {};
    const cleaned = String(brand || '').toLowerCase().trim().replace(/[^a-z0-9-]/g, '');
    if (!cleaned || cleaned.length < 2 || cleaned.length > 32) {
      return res.status(400).json({ error: 'Enter a valid brand keyword (2-32 alphanumeric characters, e.g., sbi, hdfc, npci).' });
    }

    const db = getDb();
    const candidates = [
      `${cleaned}-kyc-verify.top`,
      `${cleaned}-kyc-update.xyz`,
      `${cleaned}-secure-login.online`,
      `${cleaned}-helpdesk.icu`,
      `${cleaned}-verify-portal.shop`,
      `my-${cleaned}-support.xyz`,
      `${cleaned}online-kyc.com`,
      `${cleaned}-refund-claim.top`,
    ];

    // Also include any domains in local DB matching the brand keyword
    const dbMatches = db
      .prepare("SELECT DISTINCT normalized_value FROM indicators WHERE indicator_type = 'domain' AND normalized_value LIKE ?")
      .all(`%${cleaned}%`)
      .map((r) => r.normalized_value);

    const allDomains = [...new Set([...dbMatches, ...candidates])].slice(0, 12);

    const checks = await Promise.all(
      allDomains.map(async (domain) => {
        let ips = [];
        try {
          ips = await dns.resolve4(domain);
        } catch {
          ips = [];
        }
        const complaintHits = db
          .prepare("SELECT COUNT(DISTINCT source_id) as c FROM indicators WHERE source_type = 'complaint' AND normalized_value = ?")
          .get(domain).c;

        return {
          domain,
          resolvesLive: ips.length > 0,
          resolvedIps: ips,
          complaintHits,
          status: complaintHits > 0 ? 'Flagged in Complaints' : ips.length > 0 ? 'Active DNS Resolution' : 'Unregistered / NXDOMAIN',
        };
      })
    );

    res.json({ brand: cleaned, checks });
  } catch (err) {
    res.status(400).json({ error: err.message || 'Lookalike radar failed' });
  }
});

export default router;
