import fs from 'fs';
import path from 'path';
import { DatabaseSync } from 'node:sqlite';
import { env } from '../config/env.js';

let dbInstance = null;

export function getDb() {
  if (dbInstance) return dbInstance;

  const dir = path.dirname(env.sqlitePath);
  if (!fs.existsSync(dir)) {
    fs.mkdirSync(dir, { recursive: true });
  }

  dbInstance = new DatabaseSync(env.sqlitePath);
  dbInstance.exec('PRAGMA journal_mode = WAL;');
  dbInstance.exec('PRAGMA foreign_keys = ON;');

  initSchema(dbInstance);
  return dbInstance;
}

function initSchema(db) {
  db.exec(`
    CREATE TABLE IF NOT EXISTS investigations (
      id TEXT PRIMARY KEY,
      submitted_url TEXT NOT NULL,
      domain TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'completed',
      is_sample INTEGER NOT NULL DEFAULT 0,
      risk_score INTEGER,
      risk_level TEXT NOT NULL DEFAULT 'Unknown',
      review_status TEXT NOT NULL DEFAULT 'Pending Human Review',
      reviewer_notes TEXT DEFAULT '',
      evidence_hash TEXT NOT NULL,
      domain_info_json TEXT NOT NULL,
      security_analysis_json TEXT NOT NULL,
      external_apis_json TEXT NOT NULL,
      ai_analysis_json TEXT NOT NULL,
      matched_complaints_json TEXT NOT NULL,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_inv_domain ON investigations(domain);
    CREATE INDEX IF NOT EXISTS idx_inv_created ON investigations(created_at);

    CREATE TABLE IF NOT EXISTS complaints (
      id TEXT PRIMARY KEY,
      complaint_ref TEXT NOT NULL,
      category TEXT NOT NULL,
      complainant_region TEXT DEFAULT '',
      reported_at TEXT NOT NULL,
      amount_inr REAL DEFAULT 0,
      summary TEXT NOT NULL,
      source_filename TEXT DEFAULT '',
      is_sample INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS indicators (
      id TEXT PRIMARY KEY,
      indicator_type TEXT NOT NULL,
      value TEXT NOT NULL,
      normalized_value TEXT NOT NULL,
      source_type TEXT NOT NULL,
      source_id TEXT NOT NULL,
      risk_tag TEXT NOT NULL DEFAULT 'Observed',
      context TEXT DEFAULT '',
      extraction_source TEXT NOT NULL DEFAULT 'regex',
      is_sample INTEGER NOT NULL DEFAULT 0,
      created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_ind_norm ON indicators(indicator_type, normalized_value);
    CREATE INDEX IF NOT EXISTS idx_ind_source ON indicators(source_type, source_id);
    CREATE INDEX IF NOT EXISTS idx_ind_val ON indicators(normalized_value);

    CREATE TABLE IF NOT EXISTS activity_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      action_type TEXT NOT NULL,
      target TEXT NOT NULL,
      summary TEXT NOT NULL,
      severity TEXT NOT NULL DEFAULT 'info',
      created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS forensic_captures (
      id TEXT PRIMARY KEY,
      investigation_id TEXT NOT NULL,
      submitted_url TEXT NOT NULL,
      status TEXT NOT NULL,
      final_url TEXT DEFAULT '',
      http_status INTEGER,
      page_title TEXT DEFAULT '',
      redirect_chain_json TEXT NOT NULL DEFAULT '[]',
      screenshot_filename TEXT DEFAULT '',
      screenshot_path TEXT DEFAULT '',
      screenshot_sha256 TEXT DEFAULT '',
      screenshot_size_bytes INTEGER DEFAULT 0,
      failure_category TEXT DEFAULT '',
      failure_reason TEXT DEFAULT '',
      capture_duration_ms INTEGER DEFAULT 0,
      browser_engine TEXT DEFAULT 'playwright-core',
      safety_notes TEXT DEFAULT '',
      captured_at TEXT NOT NULL,
      FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_capture_inv ON forensic_captures(investigation_id, captured_at);

    CREATE TABLE IF NOT EXISTS payment_intelligence (
      investigation_id TEXT PRIMARY KEY,
      payment_mode TEXT NOT NULL DEFAULT 'None Detected',
      detected_modes_json TEXT NOT NULL DEFAULT '[]',
      artifacts_json TEXT NOT NULL DEFAULT '{}',
      gateway_identified TEXT NOT NULL DEFAULT 'No',
      gateway_domain TEXT NOT NULL DEFAULT 'None / Unidentified',
      beneficiary_visible TEXT NOT NULL DEFAULT 'No',
      anonymous_payment_indicator TEXT NOT NULL DEFAULT 'No',
      suspicious_payment_indicator TEXT NOT NULL DEFAULT 'No',
      illegal_unauthorised_gateway_indicator TEXT NOT NULL DEFAULT 'No',
      flags_count INTEGER NOT NULL DEFAULT 0,
      total_flags_evaluated INTEGER NOT NULL DEFAULT 16,
      triggered_flags_json TEXT NOT NULL DEFAULT '[]',
      payment_risk_percent INTEGER NOT NULL DEFAULT 0,
      ai_explanation TEXT DEFAULT '',
      human_verification_status TEXT NOT NULL DEFAULT 'Pending Human Verification',
      weights_used_json TEXT NOT NULL DEFAULT '{}',
      scanned_at TEXT NOT NULL,
      FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS evidence_uploads (
      id TEXT PRIMARY KEY,
      scope TEXT NOT NULL,
      entity_id TEXT DEFAULT '',
      original_filename TEXT NOT NULL,
      stored_filename TEXT NOT NULL,
      file_path TEXT NOT NULL,
      mime_type TEXT DEFAULT 'application/octet-stream',
      file_ext TEXT DEFAULT '',
      size_bytes INTEGER NOT NULL DEFAULT 0,
      sha256_hash TEXT NOT NULL,
      notes TEXT DEFAULT '',
      status TEXT NOT NULL DEFAULT 'stored',
      uploaded_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_uploads_scope ON evidence_uploads(scope, entity_id, uploaded_at);

    CREATE TABLE IF NOT EXISTS scoring_rules (
      id TEXT PRIMARY KEY,
      red_flag_weights_json TEXT NOT NULL,
      payment_risk_weights_json TEXT NOT NULL,
      thresholds_json TEXT NOT NULL,
      fraud_categories_json TEXT NOT NULL,
      updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS rescan_logs (
      id TEXT PRIMARY KEY,
      investigation_id TEXT NOT NULL,
      has_changes INTEGER NOT NULL DEFAULT 0,
      changes_json TEXT NOT NULL DEFAULT '[]',
      previous_snapshot_json TEXT NOT NULL DEFAULT '{}',
      current_snapshot_json TEXT NOT NULL DEFAULT '{}',
      scanned_at TEXT NOT NULL,
      FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_rescan_inv ON rescan_logs(investigation_id, scanned_at);
  `);

  // Safe migrations for existing databases
  const migrations = [
    "ALTER TABLE indicators ADD COLUMN extraction_source TEXT NOT NULL DEFAULT 'regex';",
    "ALTER TABLE investigations ADD COLUMN fraud_category TEXT DEFAULT '';",
    "ALTER TABLE investigations ADD COLUMN verified_category TEXT DEFAULT '';",
    "ALTER TABLE investigations ADD COLUMN verification_decision TEXT DEFAULT 'Pending';",
    "ALTER TABLE investigations ADD COLUMN confirmed_flags_json TEXT DEFAULT '[]';",
    "ALTER TABLE investigations ADD COLUMN reviewed_at TEXT DEFAULT '';",
  ];
  for (const sql of migrations) {
    try {
      db.exec(sql);
    } catch {
      // Column already exists
    }
  }
}

export function logActivity(actionType, target, summary, severity = 'info') {
  const db = getDb();
  db.prepare(`
    INSERT INTO activity_logs (action_type, target, summary, severity, created_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(actionType, target, summary, severity, new Date().toISOString());
}
