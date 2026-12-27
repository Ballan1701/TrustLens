import express from 'express';
import multer from 'multer';
import path from 'path';
import { getDb, logActivity } from '../db/database.js';
import {
  parseComplaintFile,
  ingestComplaintRows,
  getSampleCsvTemplate,
  extractIndicatorsWithAiFallback,
} from '../services/complaintService.js';
import {
  MAX_UPLOAD_BYTES,
  saveUploadedEvidence,
  listUploadedEvidence,
  validateUploadFile,
} from '../services/evidenceUploadService.js';

const router = express.Router();
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: MAX_UPLOAD_BYTES },
});

router.get('/', (req, res) => {
  const db = getDb();
  const { search = '', type = 'all' } = req.query;

  const complaints = db.prepare('SELECT * FROM complaints ORDER BY reported_at DESC').all();
  let indicatorQuery = `
    SELECT ind.*, c.complaint_ref, c.category, c.complainant_region, c.reported_at, c.amount_inr, c.is_sample as complaint_is_sample
    FROM indicators ind
    LEFT JOIN complaints c ON ind.source_type = 'complaint' AND ind.source_id = c.id
    WHERE ind.source_type = 'complaint'
  `;
  const params = [];

  if (type && type !== 'all') {
    indicatorQuery += ' AND ind.indicator_type = ?';
    params.push(String(type));
  }

  if (search && String(search).trim()) {
    const q = `%${String(search).trim().toLowerCase()}%`;
    indicatorQuery += ' AND (LOWER(ind.value) LIKE ? OR LOWER(c.complaint_ref) LIKE ? OR LOWER(c.category) LIKE ? OR LOWER(c.complainant_region) LIKE ?)';
    params.push(q, q, q, q);
  }

  indicatorQuery += ' ORDER BY ind.created_at DESC';
  const extractedIndicators = db.prepare(indicatorQuery).all(...params);
  const uploadedFiles = listUploadedEvidence('complaint');

  res.json({ complaints, extractedIndicators, uploadedFiles });
});

router.get('/uploads', (req, res) => {
  res.json({ uploadedFiles: listUploadedEvidence('complaint') });
});

router.post('/upload', (req, res) => {
  upload.single('file')(req, res, async (multerErr) => {
    try {
      if (multerErr) {
        return res.status(400).json({
          error:
            multerErr.code === 'LIMIT_FILE_SIZE'
              ? `File exceeds the ${MAX_UPLOAD_BYTES / (1024 * 1024)} MB limit.`
              : multerErr.message,
        });
      }
      if (!req.file) {
        return res.status(400).json({
          error: 'Please select a CSV, XLSX, PDF, PNG/JPG, or TXT file to upload.',
        });
      }

      const check = validateUploadFile(req.file);
      if (!check.valid) {
        return res.status(400).json({ error: check.error });
      }

      const ext = path.extname(req.file.originalname || '').toLowerCase();
      const isTabular = ext === '.csv' || ext === '.xlsx' || ext === '.xls';
      const isText = ext === '.txt';

      // Save file under backend/evidence/uploads/ with SHA-256 hash
      const uploadedFile = saveUploadedEvidence({
        file: req.file,
        scope: 'complaint',
        entityId: 'bulk',
        notes: req.body?.notes || '',
        status: isTabular ? 'ingested' : isText ? 'extracted' : 'evidence_stored',
      });

      const useLlm = String(req.query.useLlm || req.body?.useLlm || 'false').toLowerCase() === 'true';

      if (isTabular) {
        const rows = parseComplaintFile(req.file.buffer, req.file.originalname);
        const result = await ingestComplaintRows(rows, req.file.originalname, { useLlm });
        return res.json({ ok: true, uploadedFile, ...result });
      }

      if (isText) {
        const rawText = req.file.buffer.toString('utf8');
        const result = await ingestComplaintRows(
          [{ complaint_ref: `TXT-${Date.now().toString().slice(-5)}`, category: 'Uploaded TXT Complaint', summary: rawText }],
          req.file.originalname,
          { useLlm }
        );
        return res.json({ ok: true, uploadedFile, ...result });
      }

      // PDF / PNG / JPG stored as hashed complaint evidence artifact
      logActivity(
        'evidence_upload',
        uploadedFile.original_filename,
        `Stored complaint evidence ${uploadedFile.original_filename} (SHA-256 ${uploadedFile.sha256_hash.slice(0, 12)}...).`,
        'info'
      );
      return res.json({
        ok: true,
        uploadedFile,
        importedCount: 0,
        extractedIndicatorCount: 0,
        extractionMethod: 'evidence-only',
        message: 'File validated, hashed (SHA-256), and archived under backend/evidence/uploads/.',
      });
    } catch (err) {
      return res.status(400).json({ error: err.message || 'Failed to process uploaded file' });
    }
  });
});

// Live deterministic regex extraction endpoint for complaint narratives
router.post('/extract-text', async (req, res) => {
  try {
    const { text } = req.body || {};
    if (!text || !String(text).trim()) {
      return res.status(400).json({ error: 'Provide complaint text to extract indicators.' });
    }
    const result = await extractIndicatorsWithAiFallback(String(text));
    res.json({ ok: true, ...result });
  } catch (err) {
    res.status(500).json({ error: err.message || 'Extraction failed' });
  }
});

router.get('/sample-csv', (req, res) => {
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="trustlens_sample_complaints.csv"');
  res.send(getSampleCsvTemplate());
});

export default router;
