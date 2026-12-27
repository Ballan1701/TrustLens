import express from 'express';
import XLSX from 'xlsx';
import { getDb } from '../db/database.js';
import { buildCorrelationNetwork } from '../services/correlationService.js';

const router = express.Router();

// Threat Intelligence aggregated IOC feed
router.get('/iocs', (req, res) => {
  const db = getDb();
  const { type = 'all', search = '' } = req.query;

  let query = `
    SELECT
      indicator_type,
      normalized_value,
      MAX(value) as display_value,
      COUNT(DISTINCT source_id) as occurrence_count,
      GROUP_CONCAT(DISTINCT source_type || ':' || source_id) as sources,
      GROUP_CONCAT(DISTINCT risk_tag) as risk_tags,
      MIN(created_at) as first_seen,
      MAX(created_at) as last_seen,
      MIN(is_sample) as is_sample
    FROM indicators
    WHERE 1=1
  `;
  const params = [];

  if (type && type !== 'all') {
    query += ' AND indicator_type = ?';
    params.push(String(type));
  }

  if (search && String(search).trim()) {
    query += ' AND LOWER(normalized_value) LIKE ?';
    params.push(`%${String(search).trim().toLowerCase()}%`);
  }

  query += ' GROUP BY indicator_type, normalized_value ORDER BY occurrence_count DESC, last_seen DESC';

  const iocs = db.prepare(query).all(...params).map((row) => ({
    ...row,
    is_sample: Boolean(row.is_sample),
    sources: row.sources ? row.sources.split(',') : [],
    risk_tags: row.risk_tags ? row.risk_tags.split(',') : [],
  }));

  res.json({ iocs });
});

// Export aggregated IOCs as CSV or JSON
router.get('/export', (req, res) => {
  const db = getDb();
  const format = String(req.query.format || 'csv').toLowerCase();
  const rows = db
    .prepare(`
      SELECT
        indicator_type,
        normalized_value,
        MAX(value) as display_value,
        COUNT(DISTINCT source_id) as occurrence_count,
        GROUP_CONCAT(DISTINCT source_type || ':' || source_id) as sources,
        MAX(created_at) as last_seen
      FROM indicators
      GROUP BY indicator_type, normalized_value
      ORDER BY occurrence_count DESC, last_seen DESC
    `)
    .all();

  if (format === 'json') {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Content-Disposition', 'attachment; filename="trustlens_iocs.json"');
    return res.send(JSON.stringify({ exportedAt: new Date().toISOString(), count: rows.length, iocs: rows }, null, 2));
  }

  if (format === 'xlsx') {
    const sheetRows = rows.map((r) => ({
      'IOC Type': r.indicator_type,
      Value: r.display_value,
      'Occurrence Count': r.occurrence_count,
      'Linked Sources': r.sources || '',
      'Last Seen': r.last_seen,
    }));
    const wb = XLSX.utils.book_new();
    const ws = XLSX.utils.json_to_sheet(sheetRows);
    XLSX.utils.book_append_sheet(wb, ws, 'Threat_IOCs');
    const buf = XLSX.write(wb, { type: 'buffer', bookType: 'xlsx' });
    res.setHeader(
      'Content-Type',
      'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet'
    );
    res.setHeader('Content-Disposition', 'attachment; filename="trustlens_iocs.xlsx"');
    return res.send(buf);
  }

  const esc = (v) => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [
    'indicator_type,value,occurrence_count,sources,last_seen',
    ...rows.map((r) => [esc(r.indicator_type), esc(r.display_value), r.occurrence_count, esc(r.sources), esc(r.last_seen)].join(',')),
  ];
  res.setHeader('Content-Type', 'text/csv');
  res.setHeader('Content-Disposition', 'attachment; filename="trustlens_iocs.csv"');
  res.send(lines.join('\n'));
});

// Correlation network graph
router.get('/correlation', (req, res) => {
  const onlyRepeated = req.query.onlyRepeated === 'true';
  const indicatorType = req.query.type || 'all';
  const network = buildCorrelationNetwork({ onlyRepeated, indicatorType });
  res.json(network);
});

export default router;
