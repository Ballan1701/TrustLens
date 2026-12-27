import fs from 'fs';
import path from 'path';
import crypto from 'crypto';
import { fileURLToPath } from 'url';
import { getDb } from '../db/database.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const UPLOADS_DIR = path.resolve(__dirname, '../../evidence/uploads');
export const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

const ALLOWED_EXTENSIONS = new Set(['.csv', '.xlsx', '.xls', '.pdf', '.png', '.jpg', '.jpeg', '.txt']);

function ensureUploadsDir() {
  if (!fs.existsSync(UPLOADS_DIR)) {
    fs.mkdirSync(UPLOADS_DIR, { recursive: true });
  }
}

export function validateUploadFile(file) {
  if (!file || !file.buffer) {
    return { valid: false, error: 'No file uploaded.' };
  }
  const ext = path.extname(file.originalname || '').toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) {
    return {
      valid: false,
      error: `Unsupported file type "${ext || 'unknown'}". Allowed: CSV, XLSX, XLS, PDF, PNG, JPG/JPEG, TXT.`,
    };
  }
  if (file.size > MAX_UPLOAD_BYTES || file.buffer.byteLength > MAX_UPLOAD_BYTES) {
    return {
      valid: false,
      error: `File exceeds the ${MAX_UPLOAD_BYTES / (1024 * 1024)} MB limit.`,
    };
  }
  return { valid: true, ext };
}

/**
 * Saves an uploaded file locally under backend/evidence/uploads/, computes SHA-256 hash,
 * and records metadata in the evidence_uploads SQLite table.
 */
export function saveUploadedEvidence({ file, scope, entityId, notes = '', status = 'stored' }) {
  const check = validateUploadFile(file);
  if (!check.valid) {
    throw new Error(check.error);
  }

  ensureUploadsDir();

  const sha256Hash = crypto.createHash('sha256').update(file.buffer).digest('hex');
  const uploadedAt = new Date().toISOString();
  const safePrefix = String(`${scope}_${entityId || 'batch'}`).replace(/[^a-zA-Z0-9_-]/g, '');
  const storedFilename = `${safePrefix}_${Date.now()}_${crypto.randomBytes(3).toString('hex')}${check.ext}`;
  const fullPath = path.join(UPLOADS_DIR, storedFilename);

  fs.writeFileSync(fullPath, file.buffer);

  const id = `EVD-${Date.now()}-${Math.floor(100 + Math.random() * 900)}`;
  const relativePath = `backend/evidence/uploads/${storedFilename}`;

  const db = getDb();
  db.prepare(`
    INSERT INTO evidence_uploads (
      id, scope, entity_id, original_filename, stored_filename, file_path,
      mime_type, file_ext, size_bytes, sha256_hash, notes, status, uploaded_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    scope,
    String(entityId || ''),
    path.basename(file.originalname || storedFilename),
    storedFilename,
    relativePath,
    file.mimetype || 'application/octet-stream',
    check.ext,
    file.buffer.byteLength,
    sha256Hash,
    String(notes || '').slice(0, 1000),
    status,
    uploadedAt
  );

  return {
    id,
    scope,
    entity_id: String(entityId || ''),
    original_filename: path.basename(file.originalname || storedFilename),
    stored_filename: storedFilename,
    file_path: relativePath,
    mime_type: file.mimetype || 'application/octet-stream',
    file_ext: check.ext,
    size_bytes: file.buffer.byteLength,
    sha256_hash: sha256Hash,
    notes: String(notes || '').slice(0, 1000),
    status,
    uploaded_at: uploadedAt,
  };
}

export function listUploadedEvidence(scope, entityId = null) {
  const db = getDb();
  if (entityId) {
    return db
      .prepare('SELECT * FROM evidence_uploads WHERE scope = ? AND entity_id = ? ORDER BY uploaded_at DESC')
      .all(scope, entityId);
  }
  return db
    .prepare('SELECT * FROM evidence_uploads WHERE scope = ? ORDER BY uploaded_at DESC LIMIT 30')
    .all(scope);
}
