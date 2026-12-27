-- TrustLens AI - Reference MySQL Schema
-- Mirrors the embedded SQLite schema used out-of-the-box for zero-config execution.

CREATE DATABASE IF NOT EXISTS trustlens_ai CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
USE trustlens_ai;

CREATE TABLE IF NOT EXISTS investigations (
  id VARCHAR(32) PRIMARY KEY,
  submitted_url TEXT NOT NULL,
  domain VARCHAR(255) NOT NULL,
  status VARCHAR(32) NOT NULL DEFAULT 'completed',
  is_sample TINYINT(1) NOT NULL DEFAULT 0,
  risk_score INT NULL,
  risk_level VARCHAR(32) NOT NULL DEFAULT 'Unknown',
  review_status VARCHAR(32) NOT NULL DEFAULT 'Pending Human Review',
  reviewer_notes TEXT NULL,
  evidence_hash VARCHAR(128) NOT NULL,
  domain_info_json LONGTEXT NOT NULL,
  security_analysis_json LONGTEXT NOT NULL,
  external_apis_json LONGTEXT NOT NULL,
  ai_analysis_json LONGTEXT NOT NULL,
  matched_complaints_json LONGTEXT NOT NULL,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS complaints (
  id VARCHAR(32) PRIMARY KEY,
  complaint_ref VARCHAR(64) NOT NULL,
  category VARCHAR(128) NOT NULL,
  complainant_region VARCHAR(128) NULL,
  reported_at VARCHAR(64) NOT NULL,
  amount_inr DECIMAL(14,2) NULL,
  summary TEXT NOT NULL,
  source_filename VARCHAR(255) NULL,
  is_sample TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS indicators (
  id VARCHAR(64) PRIMARY KEY,
  indicator_type VARCHAR(32) NOT NULL,
  value VARCHAR(255) NOT NULL,
  normalized_value VARCHAR(255) NOT NULL,
  source_type VARCHAR(32) NOT NULL,
  source_id VARCHAR(64) NOT NULL,
  risk_tag VARCHAR(32) NOT NULL DEFAULT 'Observed',
  context TEXT NULL,
  is_sample TINYINT(1) NOT NULL DEFAULT 0,
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  INDEX idx_indicator_norm (indicator_type, normalized_value),
  INDEX idx_indicator_source (source_type, source_id)
);

CREATE TABLE IF NOT EXISTS activity_logs (
  id INT AUTO_INCREMENT PRIMARY KEY,
  action_type VARCHAR(64) NOT NULL,
  target VARCHAR(255) NOT NULL,
  summary TEXT NOT NULL,
  severity VARCHAR(32) NOT NULL DEFAULT 'info',
  created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
);
